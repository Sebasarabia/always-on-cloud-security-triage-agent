#!/usr/bin/env python3
"""Triage findings with the local rules and print the report. Needs no AWS account."""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from triage_agent.report_writer import render_report
from triage_agent.triage import deterministic_triage
from triage_agent.validation import FindingValidationError, validate_and_normalize_finding

SAMPLE_FILE = Path(__file__).resolve().parent.parent / "sample_findings.json"


def build_report(path: Path, run_at: datetime) -> str:
    results = []
    rejected_count = 0
    for record in json.loads(path.read_text(encoding="utf-8")):
        try:
            finding = validate_and_normalize_finding(record)
        except FindingValidationError:
            rejected_count += 1
            continue
        results.append({"finding": finding, "triage": deterministic_triage(finding)})
    return render_report(run_at, results, rejected_count)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path, nargs="?", default=SAMPLE_FILE)
    parser.add_argument(
        "--run-at",
        type=datetime.fromisoformat,
        default=datetime.now(UTC),
        help="report timestamp, for repeatable output",
    )
    args = parser.parse_args()
    print(build_report(args.file, args.run_at), end="")


if __name__ == "__main__":
    main()
