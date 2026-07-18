from copy import deepcopy

import pytest

from validation import FindingValidationError, validate_and_normalize_finding


@pytest.fixture
def valid_finding():
    return {
        "finding_id": "finding-001",
        "title": "  Public bucket\tconfigured  ",
        "description": "Anonymous access is enabled.",
        "severity": "high",
        "resource_type": "AwsS3Bucket",
        "resource_id": "arn:aws:s3:::example-bucket",
        "account_id": "111122223333",
        "region": "us-east-1",
        "created_at": "2026-07-17T08:00:00-04:00",
        "status": "new",
        "unexpected": "must not pass into the model prompt",
    }


def test_normalizes_and_allow_lists_fields(valid_finding):
    result = validate_and_normalize_finding(valid_finding)

    assert result["title"] == "Public bucket configured"
    assert result["severity"] == "HIGH"
    assert result["status"] == "NEW"
    assert result["created_at"] == "2026-07-17T12:00:00Z"
    assert "unexpected" not in result


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("account_id", "1234"),
        ("account_id", "1111222233334"),
        ("severity", "EXTREME"),
        ("status", "TRIAGED"),
        ("region", "somewhere"),
        ("created_at", "yesterday"),
        ("resource_id", "bad resource with spaces"),
    ],
)
def test_rejects_invalid_fields(valid_finding, field, value):
    finding = deepcopy(valid_finding)
    finding[field] = value

    with pytest.raises(FindingValidationError):
        validate_and_normalize_finding(finding)


def test_bounds_description_and_removes_control_characters(valid_finding):
    finding = deepcopy(valid_finding)
    finding["description"] = "unsafe\x00" + ("x" * 2000)

    result = validate_and_normalize_finding(finding)

    assert "\x00" not in result["description"]
    assert len(result["description"]) == 1500


def test_rejects_oversized_identifier_instead_of_truncating(valid_finding):
    finding = deepcopy(valid_finding)
    finding["finding_id"] = "f" * 129

    with pytest.raises(FindingValidationError, match="maximum length"):
        validate_and_normalize_finding(finding)
