# Weekend Agent Challenge: Always-On Cloud Security Triage Agent

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18887/badge)](https://www.bestpractices.dev/projects/18887)

A small, deployable AWS watcher that reviews mock cloud security findings every
30 minutes, prioritizes them with Amazon Bedrock and Amazon Nova, records the
triage state, and leaves a concise Markdown brief in Amazon S3.

This v1 deliberately uses sample findings rather than Security Hub or GuardDuty.
It has no frontend, authentication layer, third-party service, or multi-account
control plane, which keeps the project realistic for a weekend build.

Read the [AWS Builder Center article](https://builder.aws.com/content/3GeuKd8VgbcZ41DvMGYaXBYsnF7/weekend-agent-challenge-always-on-cloud-security-triage-agent)
for the story behind it. The article describes the
[July 2026 challenge version](https://github.com/Sebasarabia/always-on-cloud-security-triage-agent/tree/8aa5719);
the [changelog](CHANGELOG.md) lists what has changed since.

## Why this is an always-on agent

The user does not need to open an application or submit a prompt. EventBridge
Scheduler wakes the Lambda agent on a durable 30-minute cadence. The agent finds
work, validates it, makes bounded triage decisions, persists state, and produces
an asynchronous report for later review. An empty report also acts as a simple
heartbeat.

## Watcher category

This agent fits the **Watcher** category because it continuously monitors a
changing source of cloud findings and surfaces the items that deserve attention.
It recommends and escalates; it intentionally does not make destructive changes
to cloud resources.

## Architecture

```mermaid
flowchart LR
    E[EventBridge Scheduler<br/>30-minute rate] --> L[Lambda watcher<br/>Python 3.13]
    L -->|Query actionable status GSI| D[(DynamoDB)]
    L -->|Validated finding| B[Bedrock<br/>Nova Lite]
    L -. fallback .-> T[Local deterministic triage]
    B --> L
    T --> L
    L -->|Triage state| D
    L -->|Markdown brief| S[(Private S3)]
    L -->|JSON logs| C[CloudWatch Logs]
```

See [architecture.md](architecture.md) for the processing sequence, data model,
trust boundaries, and idempotency details.

## AWS services used

| Service | Role |
|---|---|
| Amazon EventBridge Scheduler | Invokes the watcher every 30 minutes |
| AWS Lambda | Runs the Python 3.13 agent |
| Amazon DynamoDB | Stores findings, statuses, and triage output |
| Amazon Bedrock / Amazon Nova | Produces structured security recommendations |
| Amazon S3 | Stores one timestamped Markdown brief per run |
| Amazon CloudWatch | Captures structured logs and raises an alarm when a run fails |

## Security design

- The Lambda role can query only the table's actionable-status index, update only
  that table, write only under the report bucket's `reports/` prefix, invoke only
  the configured Bedrock model, and write only to its own log group.
- The Scheduler role can invoke only this Lambda function, and only for this account.
- The S3 bucket blocks all public access, refuses requests without TLS, enforces
  bucket-owner ownership, enables versioning, and uses SSE-S3 encryption. DynamoDB
  encryption at rest and point-in-time recovery are enabled.
- Lambda has a 300-second timeout, 256 MB memory, ARM64 architecture, reserved
  concurrency of one, and a configurable 1-100 item processing bound.
- No credentials or secrets are stored in code or environment variables. The AWS
  SDK uses the Lambda execution role. Environment variables hold configuration
  names, model ID, limits, feature flags, and log level only.
- Finding data is schema-validated, allow-listed, normalized, and length-bounded
  before prompting. The prompt labels it untrusted, and model output is validated.
- The model can raise a finding's urgency but never lower it below its severity, so
  instructions hidden in a finding cannot quiet it.
- Finding and model text is escaped in reports, so it cannot add links or images.
- Logs omit finding descriptions, prompts, model output, credentials, and
  environment contents. Bedrock failures log only the exception class.
- Python and Terraform provider dependencies are locked with hashes.

The two IAM resource wildcards are narrow and necessary: `reports/*` represents
new object keys under one bucket prefix, and the log-group suffix represents log
streams that Lambda creates dynamically. There are no wildcard IAM actions and
no account-wide resource grants.

## Framework alignment

### NIST CSF

| Function | Project alignment |
|---|---|
| Detect | Queries unresolved findings and identifies high-priority cloud risks |
| Respond | Recommends concrete action and marks findings that need escalation |
| Govern / Protect | Uses least privilege, private encrypted storage, validation, bounded processing, and controlled data flow |

### OWASP serverless considerations

- **Least privilege:** separate resource-scoped Lambda and Scheduler roles.
- **Event/input validation:** Scheduler input is ignored for decisions; every
  DynamoDB finding and every model response is validated.
- **Secure secrets handling:** there are no application secrets; short-lived AWS
  role credentials are supplied by the Lambda runtime.
- **Dependency hygiene:** `uv.lock` and `.terraform.lock.hcl` pin versions and hashes,
  and the runtime package relies on AWS Lambda's boto3.
- **Safe logging:** structured logs include useful operational metadata without
  leaking finding descriptions or sensitive model data.

## Try it without AWS

This prints a report for the sample findings using the local rules. It needs only
[uv](https://docs.astral.sh/uv/):

```bash
make setup
make demo
```

## Prerequisites

- An AWS account and credentials available through the normal AWS SDK chain
- Terraform 1.10 or newer
- Python 3.13 and [uv](https://docs.astral.sh/uv/)
- Access to `amazon.nova-lite-v1:0` in the deployment region when Bedrock is
  enabled; set `bedrock_enabled = false` to run entirely with local rules

## Deploy

1. Install local test and seed dependencies:

   ```bash
   make setup
   ```

2. Initialize, review, and apply Terraform:

   ```bash
   terraform -chdir=infra init
   terraform -chdir=infra plan -out=agent.tfplan
   terraform -chdir=infra apply agent.tfplan
   ```

   To deploy without Bedrock calls:

   ```bash
   terraform -chdir=infra apply -var='bedrock_enabled=false'
   ```

3. Capture the generated names:

   ```bash
   terraform -chdir=infra output
   ```

The Lambda zip is created by Terraform's Archive provider directly from `src/`.
No credentials or generated state should be committed.

Settings you may want to change, all described in
[infra/variables.tf](infra/variables.tf):

| Variable | Default | Purpose |
|---|---|---|
| `schedule_enabled` | `true` | Set to `false` to pause the watcher |
| `schedule_expression` | `rate(30 minutes)` | How often it runs |
| `alarm_action_arns` | `[]` | Who hears about failed runs; empty means nobody |
| `report_retention_days` | `365` | When S3 deletes old reports |
| `reserved_concurrency` | `1` | Use `-1` if a new account's Lambda quota is too low |

### Cost

With the defaults, expect cents per month: every service is pay-per-use, and Bedrock is
called only for new findings. Check the
[AWS Pricing Calculator](https://calculator.aws/) for your region and volume, and see
[Cleanup](#cleanup) to remove everything.

## Seed sample findings

`sample_findings.json` contains five mock S3, IAM, EBS, EC2 networking, and
CloudTrail findings. The seed command validates each record and overwrites by
stable `finding_id`, making repeat seeding predictable.

```bash
TABLE_NAME=$(terraform -chdir=infra output -raw findings_table_name)
make seed TABLE_NAME="$TABLE_NAME" AWS_REGION=us-east-1
```

You can also run the script directly:

```bash
.venv/bin/python scripts/seed_findings.py \
  --table cloud-security-triage-agent-findings \
  --region us-east-1
```

## Run and inspect

Wait for the schedule or invoke the Lambda once after seeding:

```bash
FUNCTION_NAME=$(terraform -chdir=infra output -raw lambda_function_name)
aws lambda invoke --function-name "$FUNCTION_NAME" \
  --cli-binary-format raw-in-base64-out \
  --payload '{}' /tmp/triage-response.json
cat /tmp/triage-response.json
```

List generated reports:

```bash
BUCKET_NAME=$(terraform -chdir=infra output -raw reports_bucket_name)
aws s3 ls "s3://$BUCKET_NAME/reports/" --recursive
```

After successful processing, each finding has `status: TRIAGED`, `triaged_at`,
and a `triage` map containing `priority`, `likely_issue`, `recommended_action`,
`escalation_needed`, `analyst_summary`, and `source`. Bedrock errors or malformed
responses transparently produce `source: deterministic`.

The report header shows how many findings the local rules handled. If that is all of them
while Bedrock is enabled, look for `bedrock_fallback` in the logs, then test access
yourself:

```bash
aws bedrock get-foundation-model-availability --model-id amazon.nova-lite-v1:0
```

An `authorizationStatus` of `NOT_AUTHORIZED` means AWS has not enabled Bedrock models for
the account, which this project cannot change; contact AWS Support.

Records that fail validation get `status: REJECTED` and a `rejection_reason`. Correct the
record and set its status back to `NEW` to try again.

## Test locally

The unit tests do not require AWS credentials or network access:

```bash
make test
```

They run the whole handler against simulated AWS services, including failed reports,
time limits, concurrent changes, prompt injection, and Bedrock errors. `make check` also
runs the linters, type checker, Terraform tests, and security scanners.

## Example input

```json
{
  "finding_id": "finding-s3-public-001",
  "title": "S3 bucket permits public read access",
  "description": "The bucket policy allows anonymous GetObject access from the internet.",
  "severity": "CRITICAL",
  "resource_type": "AwsS3Bucket",
  "resource_id": "example-bucket",
  "account_id": "<mock-account-id>",
  "region": "us-east-1",
  "created_at": "2026-07-17T12:00:00Z",
  "status": "NEW"
}
```

## Example output

Each run creates a report key such as:

```text
reports/YYYY/MM/DD/<timestamp>-<fingerprint>.md
```

The brief starts with counts and a priority table, followed by one concise
recommendation section per finding. See [sample_report.md](sample_report.md) for
the complete report for the sample findings.

## Live AWS verification

In July 2026 the challenge version was deployed with Terraform in `us-east-1`. EventBridge Scheduler
invoked the Lambda agent, mock findings were triaged into DynamoDB, Markdown
reports were written to private encrypted S3 storage, and CloudWatch Logs
confirmed successful manual and scheduled runs.

Amazon Bedrock access was verified with `amazon.nova-lite-v1:0`. Deterministic
fallback remains available behind `BEDROCK_ENABLED`. No secrets are stored in the
repository. This verification used only the included mock findings; it does not
represent real Security Hub, GuardDuty, or production monitoring. See
[docs/deployment-evidence.md](docs/deployment-evidence.md) for public-safe evidence.

Version 0.1.0 was deployed and tested again in December 2026, then removed. That test used
the local rules only, because Bedrock was not available to the test account at the time.

## Cleanup

The report bucket is versioned and protected from accidental deletion while
non-empty. For a disposable challenge deployment, first allow removal of all report
versions, then destroy. The setting has no effect until it is applied:

```bash
terraform -chdir=infra apply -var='reports_force_destroy=true'
terraform -chdir=infra destroy
```

Leave `reports_force_destroy` at its default `false` when reports must be retained
or archived before infrastructure deletion.

## Contributing and security

See [CONTRIBUTING.md](CONTRIBUTING.md) to get started and [CHANGELOG.md](CHANGELOG.md)
for what changed. Please report vulnerabilities privately, as described in
[SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
