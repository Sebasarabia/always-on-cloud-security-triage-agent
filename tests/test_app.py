import io
import json
import logging
from unittest import mock

import boto3
import pytest
from botocore.exceptions import ClientError, ReadTimeoutError
from moto import mock_aws

from triage_agent import app

TABLE = "findings"
BUCKET = "reports-test"


class Context:
    aws_request_id = "request-1"

    def __init__(self, *remaining):
        self.remaining = list(remaining) or [300_000]

    def get_remaining_time_in_millis(self):
        return self.remaining.pop(0) if len(self.remaining) > 1 else self.remaining[0]


@pytest.fixture
def table(monkeypatch):
    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": "us-east-1",
        "FINDINGS_TABLE": TABLE,
        "REPORTS_BUCKET": BUCKET,
        "BEDROCK_ENABLED": "false",
        "MAX_FINDINGS_PER_RUN": "3",
    }.items():
        monkeypatch.setenv(name, value)
    with mock_aws():
        boto3.client("s3").create_bucket(Bucket=BUCKET)
        yield boto3.resource("dynamodb").create_table(
            TableName=TABLE,
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[{"AttributeName": "finding_id", "KeyType": "HASH"}],
            AttributeDefinitions=[
                {"AttributeName": name, "AttributeType": "S"}
                for name in ("finding_id", "status", "created_at")
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "status-created-at-index",
                    "KeySchema": [
                        {"AttributeName": "status", "KeyType": "HASH"},
                        {"AttributeName": "created_at", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
        )


@pytest.fixture
def logs():
    """Everything logged by any library, at any level it is enabled for."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    loggers = (logging.getLogger(), app.LOGGER)
    for logger in loggers:
        logger.addHandler(handler)
    yield stream
    for logger in loggers:
        logger.removeHandler(handler)


def get(table, finding_id):
    return table.get_item(Key={"finding_id": finding_id})["Item"]


def report(result):
    body = boto3.client("s3").get_object(Bucket=BUCKET, Key=result["report_key"])["Body"]
    return body.read().decode()


def model_reply(**overrides):
    reply = {
        "priority": "P1",
        "likely_issue": "Exposure",
        "recommended_action": "Restrict access",
        "escalation_needed": True,
        "analyst_summary": "Review now",
        **overrides,
    }
    return {"output": {"message": {"content": [{"text": json.dumps(reply)}]}}}


@pytest.fixture
def bedrock(table, monkeypatch):
    monkeypatch.setenv("BEDROCK_ENABLED", "true")
    runtime = mock.Mock()
    real_client = boto3.client
    monkeypatch.setattr(
        app.boto3,
        "client",
        lambda name, **kwargs: runtime if name == "bedrock-runtime" else real_client(name, **kwargs),
    )
    return runtime


def test_triages_findings_and_writes_report(table, raw_finding):
    table.put_item(Item=raw_finding)

    result = app.lambda_handler({}, Context())

    assert (result["triaged_count"], result["rejected_count"]) == (1, 0)
    item = get(table, "finding-001")
    assert item["status"] == "TRIAGED"
    assert item["triage"]["priority"] == "P1"
    assert "S3 bucket is public" in report(result)


def test_empty_run_still_writes_a_heartbeat_report(table):
    assert "No actionable findings" in report(app.lambda_handler({}, None))


def test_rejected_records_leave_the_queue(table, raw_finding):
    for number in range(3):
        table.put_item(
            Item={
                **raw_finding,
                "finding_id": f"bad-{number}",
                "account_id": "bad",
                "created_at": f"2026-01-0{number + 1}T00:00:00Z",
            }
        )
    table.put_item(Item=raw_finding)

    assert app.lambda_handler({}, Context())["rejected_count"] == 3
    assert get(table, "bad-0")["status"] == "REJECTED"
    assert "12 digits" in get(table, "bad-0")["rejection_reason"]
    assert app.lambda_handler({}, Context())["triaged_count"] == 1


def test_new_findings_do_not_starve_older_needs_review(table, raw_finding):
    for number in range(4):
        table.put_item(Item={**raw_finding, "finding_id": f"new-{number}"})
    table.put_item(
        Item={
            **raw_finding,
            "finding_id": "review",
            "status": "NEEDS_REVIEW",
            "created_at": "2026-01-01T00:00:00Z",
        }
    )

    assert app.lambda_handler({}, Context())["triaged_count"] == 3
    assert get(table, "review")["status"] == "TRIAGED"


def test_failed_report_keeps_findings_in_the_queue(table, raw_finding):
    table.put_item(Item=raw_finding)
    with (
        mock.patch.object(app, "write_report", side_effect=RuntimeError("S3 is down")),
        pytest.raises(RuntimeError, match="S3 is down"),
    ):
        app.lambda_handler({}, Context())

    assert get(table, "finding-001")["status"] == "NEW"
    assert app.lambda_handler({}, Context())["triaged_count"] == 1


def test_stops_early_enough_to_write_the_report(table, raw_finding):
    for number in range(3):
        table.put_item(Item={**raw_finding, "finding_id": f"f-{number}"})

    result = app.lambda_handler({}, Context(300_000, app.RESERVED_MILLISECONDS - 1))

    assert result["triaged_count"] == 1
    assert report(result)
    assert app.lambda_handler({}, Context())["triaged_count"] == 2


def test_slow_queries_still_leave_time_to_process(raw_finding):
    pages = mock.Mock()
    pages.query.return_value = {"Items": [raw_finding], "LastEvaluatedKey": {"finding_id": "x"}}

    found = app._query_actionable(pages, 25, Context(app.RESERVED_MILLISECONDS))

    assert len(found) == pages.query.call_count == len(app.ALLOWED_STATUSES)


@pytest.mark.parametrize(
    "error",
    [
        ClientError({"Error": {"Code": "ValidationException"}}, "UpdateItem"),
        ReadTimeoutError(endpoint_url="https://dynamodb.example"),
    ],
)
def test_one_failed_update_does_not_block_the_rest(table, raw_finding, monkeypatch, error):
    for number in range(3):
        table.put_item(Item={**raw_finding, "finding_id": f"f-{number}"})
    real_table = boto3.resource("dynamodb").Table(TABLE)
    real_update = real_table.update_item

    def update(**kwargs):
        if kwargs["Key"]["finding_id"] == "f-0":
            raise error
        return real_update(**kwargs)

    real_table.update_item = update
    resource = mock.Mock()
    resource.Table.return_value = real_table
    monkeypatch.setattr(app.boto3, "resource", lambda name, **kwargs: resource)

    with pytest.raises(RuntimeError, match="1 finding"):
        app.lambda_handler({}, Context())

    monkeypatch.undo()
    assert [get(table, f"f-{n}")["status"] for n in range(3)] == ["NEW", "TRIAGED", "TRIAGED"]


def test_concurrent_status_change_is_not_overwritten(table, raw_finding):
    table.put_item(Item=raw_finding)
    real_write = app.write_report

    def write_then_close(*args):
        table.put_item(Item={**raw_finding, "status": "CLOSED"})
        return real_write(*args)

    with mock.patch.object(app, "write_report", side_effect=write_then_close):
        app.lambda_handler({}, Context())

    assert get(table, "finding-001")["status"] == "CLOSED"


@pytest.mark.parametrize(
    "before", [{"severity": "LOW"}, {"severity": "LOW".ljust(3000)}, {"title": ["list"]}]
)
def test_finding_edited_during_the_run_is_triaged_again(table, raw_finding, before):
    table.put_item(Item={**raw_finding, **before})
    real_write = app.write_report

    def write_then_edit(*args):
        table.put_item(Item=raw_finding)
        return real_write(*args)

    with mock.patch.object(app, "write_report", side_effect=write_then_edit):
        app.lambda_handler({}, Context())
    assert get(table, "finding-001")["status"] == "NEW"

    app.lambda_handler({}, Context())
    assert get(table, "finding-001")["triage"]["priority"] == "P1"


def test_oversized_and_non_text_values_are_handled(table, raw_finding):
    table.put_item(Item={**raw_finding, "description": "x" * 300_000})
    table.put_item(Item={**raw_finding, "finding_id": "list", "title": ["not", "text"]})

    result = app.lambda_handler({}, Context())

    assert (result["triaged_count"], result["rejected_count"]) == (1, 1)
    assert get(table, "finding-001")["status"] == "TRIAGED"
    assert len(get(table, "finding-001")["description"]) == 300_000


def test_unencodable_model_text_does_not_block_the_report(table, bedrock, raw_finding):
    bedrock.converse.return_value = model_reply(analyst_summary="bad \ud800 text")
    table.put_item(Item=raw_finding)

    assert "bad text" in report(app.lambda_handler({}, Context()))


def test_model_cannot_quiet_a_critical_finding(table, bedrock, raw_finding):
    bedrock.converse.return_value = model_reply(priority="P4", escalation_needed=False)
    table.put_item(Item=raw_finding)

    app.lambda_handler({}, Context())

    triage = get(table, "finding-001")["triage"]
    assert (triage["priority"], triage["escalation_needed"], triage["source"]) == ("P1", True, "bedrock")


@pytest.mark.parametrize(
    "reply",
    [
        RuntimeError("throttled"),
        {"output": {"message": {"content": [{"text": "not json"}]}}},
        {"output": {"message": {"content": []}}},
        model_reply(analyst_summary=["not", "text"]),
    ],
)
def test_bedrock_problems_fall_back_to_local_rules(table, bedrock, raw_finding, reply):
    bedrock.converse.side_effect = [reply]
    table.put_item(Item=raw_finding)

    app.lambda_handler({}, Context())

    assert get(table, "finding-001")["triage"]["source"] == "deterministic"


def test_out_of_time_updates_stay_in_the_queue(table, raw_finding):
    for number in range(2):
        table.put_item(Item={**raw_finding, "finding_id": f"f-{number}"})
    context = Context(300_000, 300_000, 300_000, app.RESERVED_UPDATE_MILLISECONDS - 1)

    with pytest.raises(RuntimeError, match="1 finding"):
        app.lambda_handler({}, context)

    assert [get(table, f"f-{n}")["status"] for n in range(2)] == ["TRIAGED", "NEW"]


def test_malformed_ids_are_not_logged(table, raw_finding, logs):
    table.put_item(Item={**raw_finding, "finding_id": "sensitive marker"})

    assert app.lambda_handler({}, Context())["rejected_count"] == 1

    assert "sensitive marker" not in logs.getvalue()
    assert "invalid-" in logs.getvalue()


def test_logs_never_contain_finding_text(table, raw_finding, monkeypatch, logs):
    monkeypatch.setenv("LOG_LEVEL", "DEBUG")
    table.put_item(Item={**raw_finding, "description": "sensitive-marker"})

    app.lambda_handler({}, Context())

    assert "finding_triaged" in logs.getvalue()
    assert "sensitive-marker" not in logs.getvalue()
