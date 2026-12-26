import pytest

from triage_agent.triage import apply_severity_floor, deterministic_triage, validate_triage_result


def finding(severity="HIGH", title="S3 bucket is public", description="Anonymous access"):
    return {
        "finding_id": "finding-001",
        "title": title,
        "description": description,
        "severity": severity,
        "resource_type": "AwsS3Bucket",
        "resource_id": "arn:aws:s3:::example",
        "account_id": "111122223333",
        "region": "us-east-1",
        "created_at": "2026-07-17T12:00:00Z",
        "status": "NEW",
    }


@pytest.mark.parametrize(
    ("severity", "priority", "escalate"),
    [
        ("CRITICAL", "P1", True),
        ("HIGH", "P2", True),
        ("MEDIUM", "P3", False),
        ("LOW", "P4", False),
        ("INFORMATIONAL", "P4", False),
    ],
)
def test_priority_and_escalation_follow_severity(severity, priority, escalate):
    result = deterministic_triage(finding(severity=severity))

    assert result["priority"] == priority
    assert result["escalation_needed"] is escalate
    assert result["source"] == "deterministic"


def test_deterministic_rule_identifies_public_exposure():
    result = deterministic_triage(finding())

    assert "public exposure" in result["likely_issue"].lower()
    assert "Restrict public access" in result["recommended_action"]


def test_validates_and_bounds_bedrock_result():
    result = validate_triage_result(
        {
            "priority": "p2",
            "likely_issue": "Exposure",
            "recommended_action": "Restrict access",
            "escalation_needed": True,
            "analyst_summary": "Review now" * 100,
        }
    )

    assert result["priority"] == "P2"
    assert result["source"] == "bedrock"
    assert len(result["analyst_summary"]) == 400


def test_rejects_malformed_bedrock_result():
    with pytest.raises(ValueError):
        validate_triage_result({"priority": "urgent"})


@pytest.mark.parametrize(
    ("title", "expected"),
    [
        ("Blog catalog has no owner", "requires review"),
        ("GuardDuty is disabled", "requires review"),
        ("Volume is unencrypted", "data protection"),
        ("Role uses AdministratorAccess", "identity control"),
        ("CloudTrail log validation is off", "audit logging"),
        ("Port 22 open to ::/0", "public exposure"),
        ("S3 BlockPublicAccess is disabled", "public exposure"),
        ("Access key is 400 days old", "credential"),
    ],
)
def test_rules_match_whole_words(title, expected):
    result = deterministic_triage(finding(title=title, description="Details"))

    assert expected in result["likely_issue"].lower()


@pytest.mark.parametrize(
    ("severity", "model", "expected"),
    [
        ("CRITICAL", ("P4", False), ("P1", True)),
        ("HIGH", ("P3", False), ("P2", True)),
        ("LOW", ("P4", False), ("P4", False)),
        ("LOW", ("P1", False), ("P1", True)),
        ("MEDIUM", ("P3", True), ("P3", True)),
    ],
)
def test_model_can_raise_but_not_lower_urgency(severity, model, expected):
    triage = {"priority": model[0], "escalation_needed": model[1]}

    result = apply_severity_floor(finding(severity=severity), triage)

    assert (result["priority"], result["escalation_needed"]) == expected
