"""Deterministic security triage used directly or as the Bedrock fallback."""

from __future__ import annotations

import re
from typing import Any

from triage_agent.validation import single_line

PRIORITY_BY_SEVERITY = {
    "CRITICAL": "P1",
    "HIGH": "P2",
    "MEDIUM": "P3",
    "LOW": "P4",
    "INFORMATIONAL": "P4",
}
VALID_PRIORITIES = {"P1", "P2", "P3", "P4"}
ESCALATED_PRIORITIES = {"P1", "P2"}
TEXT_LIMITS = {
    "likely_issue": 240,
    "recommended_action": 500,
    "analyst_summary": 400,
}
REQUIRED_TRIAGE_FIELDS = {"priority", "escalation_needed", *TEXT_LIMITS}

# The first matching rule wins, so the most urgent issues come first.
_RULES = (
    (
        re.compile(r"\b(?:public(?:ly)?|internet|anonymous|blockpublicaccess)\b|0\.0\.0\.0/0|::/0"),
        "Potential unintended public exposure",
        "Restrict public access immediately, verify intended network paths, and review recent access logs.",
    ),
    (
        re.compile(r"\b(?:credentials?|access keys?|secrets?|root user)\b"),
        "Possible credential exposure or unsafe identity usage",
        "Disable or rotate the affected credential, review identity activity, "
        "and preserve relevant audit logs.",
    ),
    (
        re.compile(r"\b(?:un)?encrypt\w*|\bkms\b"),
        "Data protection control is missing or misconfigured",
        "Enable encryption with an approved KMS key and verify dependent workload compatibility.",
    ),
    (
        re.compile(r"\b(?:mfa|iam|admin\w*|\w*privileg\w*)\b"),
        "Identity control may permit excessive or weakly protected access",
        "Review the principal and policy, enforce MFA where applicable, "
        "and reduce permissions to the minimum required.",
    ),
    (
        re.compile(r"\b(?:logs?|logging|cloudtrail)\b"),
        "Security visibility or audit logging may be impaired",
        "Restore the logging control, validate delivery, and investigate the period with reduced visibility.",
    ),
)


def deterministic_triage(finding: dict[str, str]) -> dict[str, Any]:
    severity = finding["severity"]
    searchable = f"{finding['title']} {finding['description']}".lower()

    likely_issue = "Cloud security control requires review"
    recommended_action = (
        "Confirm the finding against the resource configuration, identify the owner, "
        "and remediate according to the organization's security baseline."
    )
    for pattern, issue, action in _RULES:
        if pattern.search(searchable):
            likely_issue = issue
            recommended_action = action
            break

    priority = PRIORITY_BY_SEVERITY[severity]
    return {
        "priority": priority,
        "likely_issue": likely_issue,
        "recommended_action": recommended_action,
        "escalation_needed": priority in ESCALATED_PRIORITIES,
        "analyst_summary": (
            f"{severity.title()} finding on {finding['resource_type']} "
            f"{finding['resource_id']}: {likely_issue.lower()}."
        ),
        "source": "deterministic",
    }


def validate_triage_result(value: Any) -> dict[str, Any]:
    """Validate and bound model output before it reaches storage or a report."""
    if not isinstance(value, dict) or not REQUIRED_TRIAGE_FIELDS.issubset(value):
        raise ValueError("triage result is missing required fields")
    priority = str(value["priority"]).upper().strip()
    if priority not in VALID_PRIORITIES:
        raise ValueError("triage priority is invalid")
    if not isinstance(value["escalation_needed"], bool):
        raise ValueError("escalation_needed must be a boolean")

    result: dict[str, Any] = {
        "priority": priority,
        "escalation_needed": value["escalation_needed"],
    }
    for field, limit in TEXT_LIMITS.items():
        if not isinstance(value[field], str):
            raise ValueError(f"{field} must be a string")
        text = single_line(value[field])
        if not text:
            raise ValueError(f"{field} must not be empty")
        result[field] = text[:limit]
    result["source"] = "bedrock"
    return result


def apply_severity_floor(finding: dict[str, str], triage: dict[str, Any]) -> dict[str, Any]:
    """Let the model raise urgency, but never lower it below the finding's severity.

    Finding text is untrusted, so a successful prompt injection must not be able to
    quiet a severe finding.
    """
    # "P1" sorts before "P4", so the smaller string is the more urgent priority.
    priority = min(triage["priority"], PRIORITY_BY_SEVERITY[finding["severity"]])
    escalation_needed = triage["escalation_needed"] or priority in ESCALATED_PRIORITIES
    return {**triage, "priority": priority, "escalation_needed": escalation_needed}
