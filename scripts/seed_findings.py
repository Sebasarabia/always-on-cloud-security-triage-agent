#!/usr/bin/env python3
"""Load the repository's sample findings into DynamoDB."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

import boto3

from triage_agent.validation import validate_and_normalize_finding

SAMPLE_FILE = Path(__file__).resolve().parent.parent / "sample_findings.json"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--table",
        default=os.getenv("FINDINGS_TABLE"),
        help="DynamoDB table name (or set FINDINGS_TABLE)",
    )
    parser.add_argument(
        "--file",
        type=Path,
        default=SAMPLE_FILE,
        help="JSON file containing an array of findings",
    )
    parser.add_argument("--region", help="AWS region override")
    parser.add_argument("--profile", help="AWS CLI profile name")
    args = parser.parse_args()
    if not args.table:
        parser.error("--table or FINDINGS_TABLE is required")
    return args


def main() -> None:
    args = parse_args()
    session = boto3.Session(profile_name=args.profile, region_name=args.region)
    table = session.resource("dynamodb").Table(args.table)
    records = json.loads(args.file.read_text(encoding="utf-8"))
    if not isinstance(records, list):
        raise ValueError("sample file must contain a JSON array")

    normalized = [validate_and_normalize_finding(record) for record in records]
    with table.batch_writer(overwrite_by_pkeys=["finding_id"]) as batch:
        for finding in normalized:
            batch.put_item(Item=finding)
    print(f"Seeded {len(normalized)} findings into {args.table}")


if __name__ == "__main__":
    main()
