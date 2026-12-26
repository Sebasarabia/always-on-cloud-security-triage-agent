# Deployment Evidence

This page records the July 2026 challenge deployment, before v0.1.0. Names, runtime, and
settings below describe that version. See [the last section](#v010-check-december-2026)
for the current one.

## Verification summary

| Field | Verified value |
|---|---|
| Verification completed | July 2026 |
| AWS region | `us-east-1` |
| Infrastructure management | Terraform |
| Bedrock mode | Enabled |
| Bedrock model | `amazon.nova-lite-v1:0` |
| Final schedule | `ENABLED`, `rate(30 minutes)`, UTC |
| Finding source | Repository mock findings only |

No credentials, session tokens, or unmasked account identifiers are recorded in
this evidence file.

## Resources deployed

- AWS Lambda function: `cloud-security-triage-agent-watcher`
- Amazon DynamoDB table: `cloud-security-triage-agent-findings`
- DynamoDB GSI: `status-created-at-index`
- Terraform-generated Amazon S3 reports bucket; name omitted because it contains
  an account identifier
- Amazon EventBridge Scheduler:
  `cloud-security-triage-agent-every-30-minutes`
- Amazon CloudWatch log group:
  `/aws/lambda/cloud-security-triage-agent-watcher`
- Lambda execution role and resource-scoped inline policy
- Scheduler execution role and Lambda-only invocation policy
- Lambda resource permission for the specific Scheduler resource
- S3 ownership controls, public-access block, SSE-S3 encryption, and versioning

Terraform applied `14` resources with `0` changed and `0` destroyed during the
initial deployment.

## Live security controls

The deployed configuration was queried directly after apply:

| Control | Observed value |
|---|---|
| S3 public access block | All four settings `true` |
| S3 default encryption | `AES256` |
| S3 versioning | `Enabled` |
| DynamoDB status | `ACTIVE` |
| DynamoDB encryption | `ENABLED` |
| DynamoDB point-in-time recovery | `ENABLED` |
| DynamoDB billing | `PAY_PER_REQUEST` |
| Lambda runtime | Python 3.12 on ARM64 |
| Lambda memory / timeout | 256 MB / 60 seconds |
| Lambda Bedrock flag | `true` |

## Manual invocation

The five sample findings were seeded with four records in `NEW` and one in
`NEEDS_REVIEW`. The synchronous manual Lambda invocation returned HTTP `200`:

```json
{
  "statusCode": 200,
  "triaged_count": 5,
  "rejected_count": 0,
  "report_key": "reports/YYYY/MM/DD/<timestamp>-<fingerprint>.md"
}
```

Post-run checks confirmed five `TRIAGED` records. The S3 object used content type
`text/markdown; charset=utf-8` and SSE-S3 `AES256`. CloudWatch contained a
matching structured `run_completed` event. The generated report contained five
`bedrock` triage sources and no rejected records.

Manual report path, with the account-bearing bucket component masked:

```text
s3://<reports-bucket>/reports/YYYY/MM/DD/<timestamp>-<fingerprint>.md
```

## Scheduled invocation

For timely proof, Terraform temporarily changed only the Scheduler expression to
`rate(1 minute)`. One mock finding was returned to `NEW`; the next scheduled run
processed it without manual invocation and emitted:

```json
{
  "event": "run_completed",
  "triaged_count": 1,
  "rejected_count": 0,
  "report_key": "reports/YYYY/MM/DD/<timestamp>-<fingerprint>.md"
}
```

The finding returned to `TRIAGED` with source `bedrock`. Terraform then restored
the live schedule to `ENABLED / rate(30 minutes) / UTC`.

Scheduled report path:

```text
s3://<reports-bucket>/reports/YYYY/MM/DD/<timestamp>-<fingerprint>.md
```

## Masked DynamoDB example

```json
{
  "finding_id": "finding-s3-public-001",
  "status": "TRIAGED",
  "triage": {
    "priority": "P1",
    "escalation_needed": true,
    "source": "bedrock"
  },
  "triaged_at": "<verification-time>"
}
```

## Scope statement

This deployment verifies the weekend challenge workflow against mock findings.
It does not ingest Security Hub or GuardDuty data and is not evidence of a
production monitoring deployment.

## v0.1.0 check, December 2026

The v0.1.0 code was deployed over the July stack in `us-east-1`, tested with synthetic
findings, and then removed.

| Test | Result |
|---|---|
| Five sample findings and one containing injected instructions | All `TRIAGED`, with priorities matching their severity |
| Records with an invalid account ID and an out-of-range date | `REJECTED` with a reason; the other findings were unaffected |
| Report storage made unavailable on purpose | Run failed, the finding stayed `NEW`, and the alarm fired |
| Storage restored and the schedule turned on | The next scheduled run triaged the waiting finding |

Bedrock was not available to the test account at the time, so every result came from the
local rules. The Bedrock path of v0.1.0 is covered by automated tests with simulated
responses, not by this check.
