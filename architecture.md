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
            B -->|"Triage result"| DU[("Amazon DynamoDB<br/>Triage Updates")]
            DU -->|"Persisted state"| S[("Amazon S3<br/>Markdown Reports")]
            S -->|"Operational logs"| C["Amazon CloudWatch<br/>Logs"]
            B -. "Disabled or unavailable" .-> F["Deterministic<br/>local triage"]
            F -. "Local result" .-> DU
        end
    end
```

The editable diagrams.net source is available at
[`docs/architecture.drawio`](docs/architecture.drawio).

## Processing sequence

1. EventBridge Scheduler invokes the Lambda function every 30 minutes.
2. Lambda queries the `status-created-at-index` GSI separately for `NEW` and
   `NEEDS_REVIEW`, stopping at `MAX_FINDINGS_PER_RUN`.
3. Every item is schema-validated, normalized, allow-listed, and length-bounded.
   Invalid items are skipped and counted; their descriptions are never logged.
4. When enabled, the sanitized finding is sent to Amazon Nova using Bedrock's
   `Converse` API. The system prompt treats finding content as untrusted data.
5. Bedrock output must match the expected priority/action/escalation schema.
   Disabled Bedrock, API errors, invalid JSON, and invalid output all use the
   deterministic triage rules instead.
6. Lambda conditionally updates the finding only if its actionable status has not
   changed. Successful items become `TRIAGED` and receive `triage` and `triaged_at`.
7. Lambda writes a run brief to
   `s3://<bucket>/reports/YYYY/MM/DD/<timestamp>-<fingerprint>.md` and emits
   structured operational logs.

## Data model

The DynamoDB partition key is `finding_id`. Actionable records include:

| Attribute | Purpose |
|---|---|
| `finding_id` | Stable unique identifier and partition key |
| `status` | `NEW`, `NEEDS_REVIEW`, or `TRIAGED` |
| `created_at` | ISO-8601 UTC timestamp and GSI sort key |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `INFORMATIONAL` |
| resource fields | Resource type, identifier, account, and region |
| `triage` | Validated priority, issue, action, escalation, summary, and source |
| `triaged_at` | UTC timestamp of successful triage |

The `status-created-at-index` GSI uses `status` as its partition key and
`created_at` as its sort key. This avoids scanning the table on every scheduled
run and processes older actionable findings first within each status.

## Reliability and idempotency

- Lambda reserved concurrency is one, preventing overlapping watcher runs.
- DynamoDB updates use a status condition, so a stale or concurrent invocation
  cannot overwrite a finding that another process already changed.
- Seed writes use `finding_id` as the overwrite key, so re-seeding is repeatable.
- Report keys contain a UTC timestamp and a deterministic fingerprint of the
  processed finding set. The same timestamp and finding set resolves to the same
  object key; a genuinely later run receives a new timestamped report.
- A report is written even when no findings are actionable, providing a heartbeat
  that the watcher ran.

## Trust boundaries

Finding records are untrusted. Only recognized fields are passed to Bedrock;
text is bounded, control characters are removed, identifiers are constrained,
and model output is validated before persistence. Logs contain IDs, counts,
priority, source, and exception class, but not descriptions, prompts, model
responses, credentials, or environment dumps.
