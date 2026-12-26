# Architecture

## Runtime flow

```mermaid
flowchart LR
    subgraph AWS["AWS Cloud"]
        subgraph REGION["AWS Region: us-east-1"]
            direction LR
            SCH["Amazon EventBridge<br/>Scheduler"] -->|"Scheduled invoke"| L["AWS Lambda<br/>Triage Agent"]
            L -->|"Query findings"| DF[("Amazon DynamoDB<br/>Findings Table")]
            DF -->|"Validated input"| B["Amazon Bedrock<br/>Nova Lite"]
            B -->|"Triage result"| S[("Amazon S3<br/>Markdown Reports")]
            S -->|"Persisted state"| DU[("Amazon DynamoDB<br/>Triage Updates")]
            DU -->|"Operational logs"| C["Amazon CloudWatch<br/>Logs"]
            B -. "Disabled or unavailable" .-> F["Deterministic<br/>local triage"]
            F -. "Local result" .-> S
        end
    end
```

The diagram follows one finding from left to right. Lambda makes every call; the services
do not call each other.

The editable diagrams.net source is available at
[`docs/architecture.drawio`](docs/architecture.drawio).

## Processing sequence

1. EventBridge Scheduler invokes the Lambda function every 30 minutes.
2. Lambda queries the `status-created-at-index` GSI for `NEW` and `NEEDS_REVIEW` and
   takes the oldest `MAX_FINDINGS_PER_RUN` across both.
3. Every item is schema-validated, normalized, allow-listed, and length-bounded.
   Invalid items are counted and later marked `REJECTED` with a reason, so they cannot
   fill the queue; their descriptions are never logged.
4. When enabled, the sanitized finding is sent to Amazon Nova using Bedrock's
   `Converse` API. The system prompt treats finding content as untrusted data.
5. Bedrock output must match the expected priority/action/escalation schema.
   Disabled Bedrock, API errors, invalid JSON, and invalid output all use the
   deterministic triage rules instead. The model may raise the priority but never lower
   it below the level set by the finding's severity.
6. Lambda writes a run brief to
   `s3://<bucket>/reports/YYYY/MM/DD/<timestamp>-<fingerprint>.md`.
7. Lambda then updates each finding, only if it has not changed since it was read.
   Successful items become `TRIAGED` and receive `triage` and `triaged_at`. Structured
   logs record the outcome.

## Data model

The DynamoDB partition key is `finding_id`. Actionable records include:

| Attribute | Purpose |
|---|---|
| `finding_id` | Stable unique identifier and partition key |
| `status` | `NEW`, `NEEDS_REVIEW`, `TRIAGED`, or `REJECTED` |
| `created_at` | ISO-8601 UTC timestamp and GSI sort key |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFORMATIONAL` |
| resource fields | Resource type, identifier, account, and region |
| `triage` | Validated priority, issue, action, escalation, summary, and source |
| `triaged_at` | UTC timestamp of successful triage |
| `rejection_reason`, `rejected_at` | Why and when an invalid record was rejected |

The `status-created-at-index` GSI uses `status` as its partition key and
`created_at` as its sort key. This avoids scanning the table on every scheduled
run and processes older actionable findings first. Records without a `created_at` string
are not in the index, so the watcher never sees them.

## Reliability and idempotency

- Lambda reserved concurrency is one, preventing overlapping watcher runs.
- The report is saved before any status changes. If a run fails in between, the findings
  stay in the queue and appear again in the next report: a finding may be reported twice,
  but never lost.
- The watcher stops starting new findings 90 seconds before the Lambda timeout and leaves
  the rest for the next run.
- One finding that cannot be updated does not block the others. The run still ends with
  an error, so Lambda retries it and the CloudWatch alarm fires. A record so close to
  DynamoDB's 400 KB limit that the result does not fit stays in the queue, takes up one
  place in every run, and keeps the alarm on until someone shortens it.
- DynamoDB updates require the finding to be unchanged since it was read. If someone
  edits it during a run, it keeps its place in the queue and is triaged again.
- Seed writes use `finding_id` as the overwrite key, so re-seeding is repeatable.
- Report keys contain a UTC timestamp and a deterministic fingerprint of the
  processed finding set. The same timestamp and finding set resolves to the same
  object key; a genuinely later run receives a new timestamped report.
- A report is written even when no findings are actionable, providing a heartbeat
  that the watcher ran.

## Trust boundaries

Finding records are untrusted. Only recognized fields are passed to Bedrock;
text is bounded, control characters are removed, identifiers are constrained,
and model output is validated before persistence and escaped in reports. Logs contain IDs, counts,
priority, source, and error codes, but not malformed IDs, descriptions, prompts, model
responses, credentials, or environment dumps.
