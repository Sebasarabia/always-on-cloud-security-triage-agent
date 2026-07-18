"""Deterministic security triage used directly or as the Bedrock fallback."""

from __future__ import annotations

from typing import Any

VALID_PRIORITIES = {"P1", "P2", "P3", "P4"}
REQUIRED_TRIAGE_FIELDS = {
    "priority",
    "likely_issue",
    "recommended_action",
    "escalation_needed",
    "analyst_summary",
}

_RULES = (
    (
        ("public", "internet", "0.0.0.0/0", "anonymous"),
        "Potential unintended public exposure",
        "Restrict public access immediately, verify intended network paths, and review recent access logs.",
    ),
    (
        ("credential", "access key", "secret", "root user"),
        "Possible credential exposure or unsafe identity usage",
        "Disable or rotate the affected credential, review identity activity, and preserve relevant audit logs.",
    ),
    (
        ("encrypt", "unencrypted", "kms"),
        "Data protection control is missing or misconfigured",
        "Enable encryption with an approved KMS key and verify dependent workload compatibility.",
    ),
    (
        ("mfa", "admin", "privilege", "iam"),
        "Identity control may permit excessive or weakly protected access",
        "Review the principal and policy, enforce MFA where applicable, and reduce permissions to the minimum required.",
    ),
    (
        ("logging", "cloudtrail", "disabled", "log"),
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
    for keywords, issue, action in _RULES:
        if any(keyword in searchable for keyword in keywords):
            likely_issue = issue
            recommended_action = action
            break

    priority_by_severity = {
        "CRITICAL": "P1",
        "HIGH": "P2",
        "MEDIUM": "P3",
        "LOW": "P4",
        "INFORMATIONAL": "P4",
    }
    priority = priority_by_severity[severity]
    escalation_needed = severity in {"CRITICAL", "HIGH"}

    return {
        "priority": priority,
        "likely_issue": likely_issue,
        "recommended_action": recommended_action,
        "escalation_needed": escalation_needed,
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
    limits = {
        "likely_issue": 240,
        "recommended_action": 500,
        "analyst_summary": 400,
    }
    for field, limit in limits.items():
        text = str(value[field]).strip()
        if not text:
            raise ValueError(f"{field} must not be empty")
        result[field] = text[:limit]
    result["source"] = "bedrock"
    return result
