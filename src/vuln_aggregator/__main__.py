"""Module entry point: ``python -m vuln_aggregator`` runs the CLI.

The offline demo helper is kept importable for the fixture test that was
introduced with the shared contract.
"""

from __future__ import annotations

from .cli import build_report as _build_report
from .cli import main as _main
from .merge import aggregate
from .models import Report, SourceRecord


def build_report(records: list[SourceRecord], *, generated_at: str) -> Report:
    """Aggregate raw source records and attach priority scores."""
    return _build_report(aggregate(records), generated_at=generated_at)


def main() -> int:
    return _main()


if __name__ == "__main__":
    raise SystemExit(main())
