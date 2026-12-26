"""Validation and normalization for untrusted finding records."""

from __future__ import annotations

import hashlib
import re
import unicodedata
from datetime import UTC, datetime
from typing import Any

ALLOWED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
ALLOWED_STATUSES = {"NEW", "NEEDS_REVIEW"}
MAX_ID_LENGTH = 128
MAX_TITLE_LENGTH = 160
MAX_DESCRIPTION_LENGTH = 1500
MAX_RESOURCE_LENGTH = 256
FINDING_FIELDS = (
    "finding_id",
    "title",
    "description",
    "severity",
    "resource_type",
    "resource_id",
    "account_id",
    "region",
    "created_at",
    "status",
)

_ACCOUNT_ID = re.compile(r"[0-9]{12}")
# Covers every partition, including us-gov-west-1, us-isob-east-1, and eusc-de-east-1.
_REGION = re.compile(r"[a-z]{2,4}(?:-[a-z]+)+-[0-9]{1,2}")
_SAFE_IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/+=,@$*~%#-]*")


class FindingValidationError(ValueError):
    """Raised when a finding does not meet the trusted processing contract."""


def single_line(value: str) -> str:
    """Drop control, invisible, and unencodable characters and collapse whitespace."""
    visible = "".join(
        " " if unicodedata.category(char) == "Cc" else char
        for char in value
        if unicodedata.category(char) not in {"Cf", "Cs"}
    )
    return " ".join(visible.split())


def _clean_text(value: Any, field: str, maximum: int) -> str:
    if not isinstance(value, str):
        raise FindingValidationError(f"{field} must be a string")
    cleaned = single_line(value)
    if not cleaned:
        raise FindingValidationError(f"{field} must not be empty")
    return cleaned[:maximum].rstrip()


def _identifier(value: Any, field: str, maximum: int = MAX_RESOURCE_LENGTH) -> str:
    cleaned = _clean_text(value, field, maximum + 1)
    if len(cleaned) > maximum:
        raise FindingValidationError(f"{field} exceeds maximum length")
    if not _SAFE_IDENTIFIER.fullmatch(cleaned):
        raise FindingValidationError(f"{field} contains unsupported characters")
    return cleaned


def loggable_id(value: str) -> str:
    """Return the ID if it is well formed, or a stable stand-in for untrusted text."""
    if len(value) <= MAX_ID_LENGTH and _SAFE_IDENTIFIER.fullmatch(value):
        return value
    return "invalid-" + hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def _timestamp(value: Any) -> str:
    cleaned = _clean_text(value, "created_at", 40)
    try:
        parsed = datetime.fromisoformat(cleaned)
        if parsed.tzinfo is None:
            raise FindingValidationError("created_at must include a timezone")
        # Converting dates near year 1 or 9999 to UTC can overflow.
        return parsed.astimezone(UTC).isoformat().replace("+00:00", "Z")
    except FindingValidationError:
        raise
    except (ValueError, OverflowError) as exc:
        raise FindingValidationError("created_at must be an ISO-8601 timestamp") from exc


def validate_and_normalize_finding(raw: Any) -> dict[str, str]:
    """Return the allow-listed, normalized fields safe for triage and prompting."""
    if not isinstance(raw, dict):
        raise FindingValidationError("finding must be an object")

    finding_id = _identifier(raw.get("finding_id"), "finding_id", MAX_ID_LENGTH)
    if finding_id != raw["finding_id"]:
        # It is the record's key, so the report must show it exactly as stored.
        raise FindingValidationError("finding_id contains unsupported characters")

    severity = _clean_text(raw.get("severity"), "severity", 20).upper()
    if severity == "INFO":
        severity = "INFORMATIONAL"
    if severity not in ALLOWED_SEVERITIES:
        raise FindingValidationError("severity is not supported")

    status = _clean_text(raw.get("status"), "status", 20).upper()
    if status not in ALLOWED_STATUSES:
        raise FindingValidationError("status must be NEW or NEEDS_REVIEW")

    account_id = _clean_text(raw.get("account_id"), "account_id", 13)
    if not _ACCOUNT_ID.fullmatch(account_id):
        raise FindingValidationError("account_id must contain exactly 12 digits")

    region = _clean_text(raw.get("region"), "region", 32).lower()
    if not _REGION.fullmatch(region):
        raise FindingValidationError("region is not a valid AWS region format")

    return {
        "finding_id": finding_id,
        "title": _clean_text(raw.get("title"), "title", MAX_TITLE_LENGTH),
        "description": _clean_text(raw.get("description"), "description", MAX_DESCRIPTION_LENGTH),
        "severity": severity,
        "resource_type": _identifier(raw.get("resource_type"), "resource_type", 128),
        "resource_id": _identifier(raw.get("resource_id"), "resource_id"),
        "account_id": account_id,
        "region": region,
        "created_at": _timestamp(raw.get("created_at")),
        "status": status,
    }
