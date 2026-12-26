"""AWS Lambda entry point for the always-on cloud security triage agent."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key
from botocore.config import Config as BotoConfig
from botocore.exceptions import BotoCoreError, ClientError

from triage_agent.bedrock_client import BEDROCK_CLIENT_CONFIG, BedrockTriageClient
from triage_agent.config import Config
from triage_agent.report_writer import write_report
from triage_agent.triage import apply_severity_floor, deterministic_triage
from triage_agent.validation import (
    ALLOWED_STATUSES,
    FINDING_FIELDS,
    FindingValidationError,
    loggable_id,
    validate_and_normalize_finding,
)

# A dedicated logger: raising the root logger to DEBUG would make botocore log
# request bodies, which contain finding text and prompts.
LOGGER = logging.getLogger("triage_agent")
LOGGER.propagate = False
if not LOGGER.handlers:
    LOGGER.addHandler(logging.StreamHandler())

# Stop starting new findings when less than this is left, so there is always time to
# finish the current one (about 37 s at worst), write the report (27 s), and save results.
RESERVED_MILLISECONDS = 90_000
# Stop saving results when a slow update (about 15 s at worst) might not finish.
RESERVED_UPDATE_MILLISECONDS = 16_000
S3_CLIENT_CONFIG = BotoConfig(
    connect_timeout=3, read_timeout=10, retries={"mode": "standard", "total_max_attempts": 2}
)
DYNAMODB_CLIENT_CONFIG = BotoConfig(
    connect_timeout=2, read_timeout=5, retries={"mode": "standard", "total_max_attempts": 2}
)

# Longer than any accepted value and than the longest possible DynamoDB key.
MAX_STORED_LENGTH = 2048


def _log(level: int, event: str, **fields: Any) -> None:
    LOGGER.log(level, json.dumps({"event": event, **fields}, separators=(",", ":")))


def _time_left(context: Any, needed: int) -> bool:
    return context is None or context.get_remaining_time_in_millis() >= needed


def _trim(item: dict[str, Any]) -> dict[str, Any]:
    """Keep only the text that validation needs, so huge records cannot exhaust memory."""
    return {
        field: item[field][:MAX_STORED_LENGTH] for field in FINDING_FIELDS if isinstance(item.get(field), str)
    }


def _query_actionable(table: Any, limit: int, context: Any) -> list[dict[str, Any]]:
    """Return the oldest actionable records across every actionable status."""
    items: list[dict[str, Any]] = []
    for status in sorted(ALLOWED_STATUSES):
        found: list[dict[str, Any]] = []
        cursor = None
        while len(found) < limit:
            request: dict[str, Any] = {
                "IndexName": "status-created-at-index",
                "KeyConditionExpression": Key("status").eq(status),
                "Limit": limit - len(found),
                "ScanIndexForward": True,
            }
            if cursor:
                request["ExclusiveStartKey"] = cursor
            response = table.query(**request)
            found.extend(_trim(item) for item in response.get("Items", []))
            cursor = response.get("LastEvaluatedKey")
            # Leave time to process what is already loaded.
            if not cursor or not _time_left(context, RESERVED_MILLISECONDS + 30_000):
                break
        items.extend(found)
    items.sort(key=lambda item: item["created_at"])
    return items[:limit]


def _close_finding(table: Any, raw: dict[str, Any], status: str, **attributes: Any) -> str:
    """Move a finding out of the queue unless it changed since it was read.

    Returns "saved", "skipped" (someone else changed it first), or "failed".
    """
    finding_id = raw["finding_id"]
    changes = {"status": status, **attributes}
    names = {f"#{name}": name for name in (*FINDING_FIELDS, *attributes)}
    values = {f":new_{name}": value for name, value in changes.items()}
    conditions = []
    for name in FINDING_FIELDS:
        if name not in raw:
            # Missing or not text when it was read, and it must still be.
            conditions.append(f"NOT attribute_type(#{name}, :text)")
            values[":text"] = "S"
        else:
            # Only the start of an oversized value was read, so only that can be compared.
            trimmed = len(raw[name]) == MAX_STORED_LENGTH
            conditions.append(f"begins_with(#{name}, :old_{name})" if trimmed else f"#{name} = :old_{name}")
            values[f":old_{name}"] = raw[name]
    try:
        table.update_item(
            Key={"finding_id": finding_id},
            UpdateExpression="SET " + ", ".join(f"#{name} = :new_{name}" for name in changes),
            ConditionExpression=" AND ".join(conditions),
            ExpressionAttributeNames=names,
            ExpressionAttributeValues=values,
        )
    except (ClientError, BotoCoreError) as exc:
        code = type(exc).__name__
        if isinstance(exc, ClientError):
            code = exc.response.get("Error", {}).get("Code", "Unknown")
        if code == "ConditionalCheckFailedException":
            _log(logging.INFO, "finding_skipped_concurrent_update", finding_id=loggable_id(finding_id))
            return "skipped"
        # One record that cannot be saved must not block the ones after it.
        _log(logging.ERROR, "finding_update_failed", finding_id=loggable_id(finding_id), error_code=code)
        return "failed"
    return "saved"


def _triage(bedrock: BedrockTriageClient | None, finding: dict[str, str]) -> dict[str, Any]:
    if bedrock:
        try:
            return apply_severity_floor(finding, bedrock.triage(finding))
        except Exception as exc:  # Bedrock errors must not stop watcher operation.
            _log(
                logging.WARNING,
                "bedrock_fallback",
                finding_id=finding["finding_id"],
                error_type=type(exc).__name__,
            )
    return deterministic_triage(finding)


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    config = Config.from_env()
    LOGGER.setLevel(config.log_level)
    run_at = datetime.now(UTC)
    timestamp = run_at.isoformat().replace("+00:00", "Z")
    request_id = getattr(context, "aws_request_id", "local")
    _log(logging.INFO, "run_started", request_id=request_id)

    table = boto3.resource("dynamodb", config=DYNAMODB_CLIENT_CONFIG).Table(config.findings_table)
    bedrock = None
    if config.bedrock_enabled:
        bedrock = BedrockTriageClient(
            boto3.client("bedrock-runtime", config=BEDROCK_CLIENT_CONFIG),
            config.bedrock_model_id,
        )

    raw_findings = _query_actionable(table, config.max_findings_per_run, context)
    _log(logging.INFO, "findings_loaded", count=len(raw_findings))
    results: list[dict[str, Any]] = []
    # Records to take out of the queue, with their new status and attributes.
    outcomes: list[tuple[dict[str, Any], str, dict[str, Any]]] = []
    rejected_count = 0

    for index, raw in enumerate(raw_findings):
        if not _time_left(context, RESERVED_MILLISECONDS):
            _log(logging.WARNING, "run_out_of_time", deferred_count=len(raw_findings) - index)
            break
        try:
            finding = validate_and_normalize_finding(raw)
        except FindingValidationError as exc:
            rejected_count += 1
            reason = str(exc)
            _log(
                logging.WARNING,
                "finding_rejected",
                finding_id=loggable_id(raw["finding_id"]),
                reason=reason,
            )
            # Left in the queue, invalid records would eventually fill every run.
            rejection = {"rejection_reason": reason, "rejected_at": timestamp}
            outcomes.append((raw, "REJECTED", rejection))
            continue
        triage = _triage(bedrock, finding)
        results.append({"finding": finding, "triage": triage})
        outcomes.append((raw, "TRIAGED", {"triage": triage, "triaged_at": timestamp}))

    # The report comes first. If it fails, the findings stay in the queue and the next
    # run picks them up; the other way round, they would never appear in any report.
    report_key = write_report(
        boto3.client("s3", config=S3_CLIENT_CONFIG), config.reports_bucket, run_at, results, rejected_count
    )

    failed_updates = 0
    for index, (raw, status, attributes) in enumerate(outcomes):
        if not _time_left(context, RESERVED_UPDATE_MILLISECONDS):
            failed_updates += len(outcomes) - index
            _log(logging.ERROR, "updates_out_of_time", unsaved_count=len(outcomes) - index)
            break
        outcome = _close_finding(table, raw, status, **attributes)
        if outcome == "failed":
            failed_updates += 1
        elif outcome == "saved" and status == "TRIAGED":
            _log(
                logging.INFO,
                "finding_triaged",
                finding_id=loggable_id(raw["finding_id"]),
                priority=attributes["triage"]["priority"],
                source=attributes["triage"]["source"],
            )

    _log(
        logging.INFO,
        "run_completed",
        request_id=request_id,
        triaged_count=len(results),
        local_rules_count=sum(item["triage"]["source"] == "deterministic" for item in results),
        rejected_count=rejected_count,
        failed_update_count=failed_updates,
        report_key=report_key,
    )
    if failed_updates:
        # Fail the invocation so Lambda retries it and the error alarm fires.
        raise RuntimeError(f"{failed_updates} finding(s) could not be updated")
    return {
        "statusCode": 200,
        "triaged_count": len(results),
        "rejected_count": rejected_count,
        "report_key": report_key,
    }
