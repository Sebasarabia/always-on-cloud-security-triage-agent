"""Runtime configuration loaded from non-secret environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _required(name: str) -> str:
    value = os.getenv(name, "").strip()
    if not value:
        raise ValueError(f"Missing required environment variable: {name}")
    return value


def _boolean(name: str, default: bool) -> bool:
    raw = os.getenv(name, str(default)).strip().lower()
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    raise ValueError(f"{name} must be a boolean")


def _bounded_int(name: str, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(os.getenv(name, str(default)))
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer") from exc
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


@dataclass(frozen=True)
class Config:
    findings_table: str
    reports_bucket: str
    bedrock_enabled: bool
    bedrock_model_id: str
    max_findings_per_run: int
    log_level: str

    @classmethod
    def from_env(cls) -> "Config":
        log_level = os.getenv("LOG_LEVEL", "INFO").strip().upper()
        if log_level not in {"DEBUG", "INFO", "WARNING", "ERROR"}:
            raise ValueError("LOG_LEVEL must be DEBUG, INFO, WARNING, or ERROR")
        return cls(
            findings_table=_required("FINDINGS_TABLE"),
            reports_bucket=_required("REPORTS_BUCKET"),
            bedrock_enabled=_boolean("BEDROCK_ENABLED", True),
            bedrock_model_id=os.getenv(
                "BEDROCK_MODEL_ID", "amazon.nova-lite-v1:0"
            ).strip(),
            max_findings_per_run=_bounded_int(
                "MAX_FINDINGS_PER_RUN", 25, minimum=1, maximum=100
            ),
            log_level=log_level,
        )
