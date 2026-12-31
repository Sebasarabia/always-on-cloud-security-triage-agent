# Changelog

Notable changes to this project. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- The README links to the article about the July 2026 challenge version.
- The README shows the OpenSSF Best Practices badge.

### Changed

- CI uses newer versions of `uv`, Terraform, Trivy, and markdownlint.

## [0.1.0] - 2026-12-26

First tagged release. The changes below are relative to the July 2026 challenge version.

### Added

- Records that fail validation move to `REJECTED` with a `rejection_reason`.
- `make demo` prints a report from the sample findings without an AWS account.
- Reports and logs show how many findings the local rules handled.
- A CloudWatch alarm for failed runs, with optional `alarm_action_arns`.
- `report_retention_days`, `log_retention_days`, and `reserved_concurrency` settings.
- Handler, Bedrock, configuration, report, and Terraform tests.
- CI, CodeQL, OpenSSF Scorecard, Dependabot, and contributor documentation.

### Changed

- The code is now the `triage_agent` package and runs on Python 3.13.
- `uv` and `uv.lock` replace `pip` and the requirements files.
- Terraform 1.10 or newer and AWS provider 6.54 or newer are required.
- The schedule is named `<project_name>-schedule`, because its rate is configurable.
- Reports expire after 365 days by default. Set `report_retention_days` before upgrading
  if older reports must be kept.
- The Lambda timeout is 300 seconds instead of 60.

### Fixed

- Invalid records no longer stay in the queue, where enough of them stopped all triage.
- An out-of-range timestamp no longer stops every run.
- Findings are marked `TRIAGED` only after their report is saved, so a failed or slow run
  no longer leaves findings out of every report.
- Findings in `NEEDS_REVIEW` are no longer held back by a steady flow of `NEW` ones.
- The cleanup instructions apply `reports_force_destroy` first, so the bucket can be deleted.
- Local rules match whole words, so "blog" no longer counts as logging.

### Security

- The model can raise a finding's urgency but never lower it below its severity, so text
  inside a finding cannot quiet it.
- Finding and model text is escaped in reports and cannot add headings, links, or images.
- `LOG_LEVEL=DEBUG` no longer makes the AWS SDK log finding text and prompts.
- The reports bucket refuses requests without TLS, the Scheduler role can be used only
  from the same account, and the model permission is absent when Bedrock is disabled.

[Unreleased]: https://github.com/Sebasarabia/always-on-cloud-security-triage-agent/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Sebasarabia/always-on-cloud-security-triage-agent/releases/tag/v0.1.0
