# Contributing

Contributions are welcome through pull requests. By contributing, you agree that your
contribution is licensed under the [MIT License](LICENSE) and that you follow the
[code of conduct](CODE_OF_CONDUCT.md).

## Set up

You need Python 3.13, [uv](https://docs.astral.sh/uv/), and Terraform 1.10 or newer. No
AWS account is needed to develop or test.

```bash
make setup   # installs exactly what uv.lock records
make demo    # prints a report from the sample findings
make test
```

## Before you open a pull request

- `make format` fixes Python and Terraform formatting.
- `make check` runs everything CI runs except CodeQL. It also needs
  [TFLint](https://github.com/terraform-linters/tflint),
  [Trivy](https://trivy.dev), and Node.js.
- Add a test for changed behavior and a line under "Unreleased" in
  [CHANGELOG.md](CHANGELOG.md).
- If the report format changes, refresh the sample:
  `.venv/bin/python scripts/run_local.py --run-at 2026-07-17T12:30:00+00:00 > sample_report.md`.
- After changing dependencies in `pyproject.toml`, run `make lock` and commit both files.

Use synthetic data only. Never commit real findings, account IDs, credentials, Terraform
state, or plan files. The agent recommends and never changes the resources it reviews;
please open an issue before proposing anything that would.
