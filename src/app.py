"""AWS Lambda entry point for the always-on cloud security triage agent."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

import boto3
from boto3.dynamodb.conditions import Key

from bedrock_client import BedrockTriageClient
from config import Config
from report_writer import write_report
from triage import deterministic_triage
from validation import FindingValidationError, validate_and_normalize_finding

LOGGER = logging.getLogger()
LOGGER.handlers.clear()
LOGGER.addHandler(logging.StreamHandler())


def _log(level: int, event: str, **fields: Any) -> None:
    LOGGER.log(level, json.dumps({"event": event, **fields}, separators=(",", ":")))


def _query_actionable(table: Any, limit: int) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for status in ("NEW", "NEEDS_REVIEW"):
        cursor = None
        while len(items) < limit:
            request: dict[str, Any] = {
                "IndexName": "status-created-at-index",
                "KeyConditionExpression": Key("status").eq(status),
                "Limit": min(limit - len(items), 25),
                "ScanIndexForward": True,
            }
            if cursor:
                request["ExclusiveStartKey"] = cursor
            response = table.query(**request)
            items.extend(response.get("Items", []))
            cursor = response.get("LastEvaluatedKey")
            if not cursor:
                break
        if len(items) >= limit:
            break
    return items


def _update_finding(table: Any, finding: dict[str, str], triage: dict[str, Any], run_at: str) -> None:
    table.update_item(
        Key={"finding_id": finding["finding_id"]},
        UpdateExpression=(
            "SET #status = :triaged, triage = :triage, triaged_at = :triaged_at"
        ),
        ConditionExpression="#status = :expected_status",
        ExpressionAttributeNames={"#status": "status"},
        ExpressionAttributeValues={
            ":triaged": "TRIAGED",
            ":triage": triage,
            ":triaged_at": run_at,
            ":expected_status": finding["status"],
        },
    )


def lambda_handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    config = Config.from_env()
    LOGGER.setLevel(config.log_level)
    run_at = datetime.now(timezone.utc)
    request_id = getattr(context, "aws_request_id", "local")
    _log(logging.INFO, "run_started", request_id=request_id)

    dynamodb = boto3.resource("dynamodb")
    table = dynamodb.Table(config.findings_table)
    s3 = boto3.client("s3")
    bedrock = None
    if config.bedrock_enabled:
        bedrock = BedrockTriageClient(
            boto3.client("bedrock-runtime"), config.bedrock_model_id
        )

    raw_findings = _query_actionable(table, config.max_findings_per_run)
    _log(logging.INFO, "findings_loaded", count=len(raw_findings))
    results: list[dict[str, Any]] = []
    rejected_count = 0

    for raw in raw_findings:
        finding_id = str(raw.get("finding_id", "unknown"))[:128]
        try:
            finding = validate_and_normalize_finding(raw)
        except FindingValidationError as exc:
            rejected_count += 1
            _log(
                logging.WARNING,
                "finding_rejected",
                finding_id=finding_id,
                reason=str(exc),
            )
            continue

        triage = None
        if bedrock:
            try:
                triage = bedrock.triage(finding)
            except Exception as exc:  # Bedrock errors must not stop watcher operation.
                _log(
                    logging.WARNING,
                    "bedrock_fallback",
                    finding_id=finding["finding_id"],
                    error_type=type(exc).__name__,
                )
        if triage is None:
            triage = deterministic_triage(finding)

        try:
            _update_finding(
                table,
                finding,
                triage,
                run_at.isoformat().replace("+00:00", "Z"),
            )
        except table.meta.client.exceptions.ConditionalCheckFailedException:
            _log(
                logging.INFO,
                "finding_skipped_concurrent_update",
                finding_id=finding["finding_id"],
            )
            continue
        results.append({"finding": finding, "triage": triage})
        _log(
            logging.INFO,
            "finding_triaged",
            finding_id=finding["finding_id"],
            priority=triage["priority"],
            source=triage["source"],
        )

    report_key = write_report(
        s3, config.reports_bucket, run_at, results, rejected_count
    )
    _log(
        logging.INFO,
        "run_completed",
        request_id=request_id,
        triaged_count=len(results),
        rejected_count=rejected_count,
        report_key=report_key,
    )
    return {
        "statusCode": 200,
        "triaged_count": len(results),
        "rejected_count": rejected_count,
        "report_key": report_key,
    }
