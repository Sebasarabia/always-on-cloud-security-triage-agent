"""Validation and normalization for untrusted finding records."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any

ALLOWED_SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"}
ALLOWED_STATUSES = {"NEW", "NEEDS_REVIEW"}
MAX_TITLE_LENGTH = 160
MAX_DESCRIPTION_LENGTH = 1500
MAX_RESOURCE_LENGTH = 256

_ACCOUNT_ID = re.compile(r"^\d{12}$")
_REGION = re.compile(r"^[a-z]{2}(?:-gov)?-[a-z]+-\d$")
_SAFE_IDENTIFIER = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+=,@-]*$")
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


class FindingValidationError(ValueError):
    """Raised when a finding does not meet the trusted processing contract."""


def _clean_text(value: Any, field: str, maximum: int) -> str:
    if not isinstance(value, str):
        raise FindingValidationError(f"{field} must be a string")
    cleaned = _CONTROL_CHARACTERS.sub(" ", value).strip()
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    if not cleaned:
        raise FindingValidationError(f"{field} must not be empty")
    if len(cleaned) > maximum:
        cleaned = cleaned[:maximum].rstrip()
    return cleaned


def _identifier(value: Any, field: str, maximum: int = MAX_RESOURCE_LENGTH) -> str:
    cleaned = _clean_text(value, field, maximum + 1)
    if len(cleaned) > maximum:
        raise FindingValidationError(f"{field} exceeds maximum length")
    if not _SAFE_IDENTIFIER.fullmatch(cleaned):
        raise FindingValidationError(f"{field} contains unsupported characters")
    return cleaned


def _timestamp(value: Any) -> str:
    cleaned = _clean_text(value, "created_at", 40)
    try:
        parsed = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FindingValidationError("created_at must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise FindingValidationError("created_at must include a timezone")
    return parsed.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def validate_and_normalize_finding(raw: Any) -> dict[str, str]:
    """Return the allow-listed, normalized fields safe for triage and prompting."""
    if not isinstance(raw, dict):
        raise FindingValidationError("finding must be an object")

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
        "finding_id": _identifier(raw.get("finding_id"), "finding_id", 128),
        "title": _clean_text(raw.get("title"), "title", MAX_TITLE_LENGTH),
        "description": _clean_text(
            raw.get("description"), "description", MAX_DESCRIPTION_LENGTH
        ),
        "severity": severity,
        "resource_type": _identifier(raw.get("resource_type"), "resource_type", 128),
        "resource_id": _identifier(raw.get("resource_id"), "resource_id"),
        "account_id": account_id,
        "region": region,
        "created_at": _timestamp(raw.get("created_at")),
        "status": status,
    }
