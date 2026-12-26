"""Markdown report rendering and S3 persistence."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime
from typing import Any

_MARKDOWN_SPECIAL = re.compile(r"([\\`*_\[\]|~])")
_AUTOLINK = re.compile(r"(?<=[A-Za-z])(?=://)|(?<=www)(?=\.)", re.IGNORECASE)


def _inline(value: Any) -> str:
    """Render untrusted text literally: no Markdown, HTML, links, or remote images."""
    # GitHub links addresses and mentions even when the "@" is escaped.
    text = " ".join(str(value).split()).replace("@", "(at)")
    text = _MARKDOWN_SPECIAL.sub(r"\\\1", text)
    text = _AUTOLINK.sub(r"\\", text)
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _yes_no(value: bool) -> str:
    return "Yes" if value else "No"


def finding_set_fingerprint(findings: list[dict[str, Any]]) -> str:
    stable = [
        {
            "finding_id": item["finding"]["finding_id"],
            "created_at": item["finding"]["created_at"],
            "triage": item["triage"],
        }
        for item in sorted(findings, key=lambda item: item["finding"]["finding_id"])
    ]
    encoded = json.dumps(stable, sort_keys=True, separators=(",", ":")).encode()
    return hashlib.sha256(encoded).hexdigest()[:12]


def render_report(
    run_at: datetime,
    results: list[dict[str, Any]],
    rejected_count: int = 0,
) -> str:
    escalation_count = sum(1 for item in results if item["triage"]["escalation_needed"])
    local_count = sum(1 for item in results if item["triage"]["source"] == "deterministic")
    lines = [
        "# Cloud Security Triage Brief",
        "",
        f"- **Run time (UTC):** {run_at.isoformat().replace('+00:00', 'Z')}",
        f"- **Findings triaged:** {len(results)}",
        f"- **Escalations recommended:** {escalation_count}",
        f"- **Triaged by local rules:** {local_count}",
        f"- **Rejected records:** {rejected_count}",
        "",
    ]
    if not results:
        lines.extend(["No actionable findings were available for this run.", ""])
        return "\n".join(lines)

    ordered = sorted(results, key=lambda x: (x["triage"]["priority"], x["finding"]["finding_id"]))
    lines.extend(
        [
            "## Priority Summary",
            "",
            "| Priority | Finding | Severity | Escalate |",
            "|---|---|---|---|",
        ]
    )
    for item in ordered:
        finding, triage = item["finding"], item["triage"]
        lines.append(
            f"| {triage['priority']} | {_inline(finding['title'])} | "
            f"{finding['severity']} | {_yes_no(triage['escalation_needed'])} |"
        )

    lines.extend(["", "## Recommendations", ""])
    for item in ordered:
        finding, triage = item["finding"], item["triage"]
        lines.extend(
            [
                f"### {triage['priority']} - {_inline(finding['title'])}",
                "",
                # Validation keeps backticks out of identifiers, so code spans are safe.
                f"- **Finding ID:** `{finding['finding_id']}`",
                f"- **Resource:** `{finding['resource_type']}` / `{finding['resource_id']}`",
                f"- **Likely issue:** {_inline(triage['likely_issue'])}",
                f"- **Recommended action:** {_inline(triage['recommended_action'])}",
                f"- **Escalation needed:** {_yes_no(triage['escalation_needed'])}",
                f"- **Triage source:** `{triage['source']}`",
                f"- **Summary:** {_inline(triage['analyst_summary'])}",
                "",
            ]
        )
    return "\n".join(lines)


def write_report(
    s3_client: Any,
    bucket: str,
    run_at: datetime,
    results: list[dict[str, Any]],
    rejected_count: int = 0,
) -> str:
    fingerprint = finding_set_fingerprint(results)
    timestamp = run_at.strftime("%Y%m%dT%H%M%S%fZ")
    key = f"reports/{run_at:%Y/%m/%d}/{timestamp}-{fingerprint}.md"
    s3_client.put_object(
        Bucket=bucket,
        Key=key,
        Body=render_report(run_at, results, rejected_count).encode("utf-8"),
        ContentType="text/markdown; charset=utf-8",
        ServerSideEncryption="AES256",
        Metadata={"finding-set": fingerprint},
    )
    return key
