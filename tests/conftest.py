import pytest


@pytest.fixture
def raw_finding():
    return {
        "finding_id": "finding-001",
        "title": "S3 bucket is public",
        "description": "Anonymous access is enabled.",
        "severity": "CRITICAL",
        "resource_type": "AwsS3Bucket",
        "resource_id": "arn:aws:s3:::example-bucket",
        "account_id": "111122223333",
        "region": "us-east-1",
        "created_at": "2026-07-17T12:00:00Z",
        "status": "NEW",
    }
