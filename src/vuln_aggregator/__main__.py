"""Run an offline demo against the project contract fixture."""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from .merge import aggregate
from .models import Report, ReportItem, SourceRecord
from .scoring import score


def build_report(records: list[SourceRecord], *, generated_at: str) -> Report:
    items: list[ReportItem] = [{**item, "priority": score(item)} for item in aggregate(records)]

    def order(item: ReportItem) -> tuple[bool, float, str]:
        priority = item["priority"]["priority_score"]
        return priority is None, -(priority or 0), item["canonical_id"]

    return {"schema_version": "1.0", "generated_at": generated_at, "items": sorted(items, key=order)}


def main() -> int:
    parser = argparse.ArgumentParser(prog="python -m vuln_aggregator")
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="run the offline fixture pipeline")
    demo.add_argument("--input", type=Path, default=Path("tests/fixtures/source-records.json"))
    demo.add_argument("--output", type=Path)
    args = parser.parse_args()

    try:
        raw = json.loads(args.input.read_text(encoding="utf-8"))
        if not isinstance(raw, list) or not all(isinstance(record, dict) for record in raw):
            raise ValueError("fixture must contain an array of SourceRecord objects")
        records = cast(list[SourceRecord], raw)
        now = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
        report_text = json.dumps(build_report(records, generated_at=now), ensure_ascii=False, indent=2) + "\n"
        if args.output is None:
            print(report_text, end="")
        else:
            args.output.write_text(report_text, encoding="utf-8")
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.exit(1, f"demo: {error}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
