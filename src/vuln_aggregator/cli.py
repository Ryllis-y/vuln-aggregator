"""Command line interface (member C): demo, sync, query and JSON export.

Adapters belong to member A, so they are imported lazily: until the adapter
branch is merged, ``sync`` reports the missing sources as "unavailable"
instead of failing to import the whole CLI.  Storage and merging belong to
member B and are used through the published contract only.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any, Mapping, Sequence

from .merge import aggregate
from .models import Report, ReportItem, SourceRecord, Vulnerability, utc_timestamp
from .scoring import score
from .storage import Repository
from .sync import ALL_SOURCES, SyncResult, now, run_sync

DEFAULT_DATABASE = "vulnerabilities.sqlite3"

# Adapter modules are owned by member A; the CLI only knows their names.
ADAPTERS = {
    "osv": ("vuln_aggregator.adapters.osv", "OsvAdapter"),
    "ghsa": ("vuln_aggregator.adapters.ghsa", "GhsaAdapter"),
    "nvd": ("vuln_aggregator.adapters.nvd", "NvdAdapter"),
    "cisa_kev": ("vuln_aggregator.adapters.cisa_kev", "CisaKevAdapter"),
    "cnnvd": ("vuln_aggregator.adapters.cnnvd", "CnnvdAdapter"),
}


def build_report(
    vulnerabilities: Sequence[Vulnerability], *, generated_at: str
) -> Report:
    """Attach priority scores and sort: scored first, then by canonical id."""
    items: list[ReportItem] = [{**item, "priority": score(item)} for item in vulnerabilities]
    items.sort(key=_order)
    return {"schema_version": "1.0", "generated_at": generated_at, "items": items}


def _order(item: ReportItem) -> tuple[bool, float, str]:
    total = item["priority"]["priority_score"]
    return total is None, -(total or 0), item["canonical_id"]


def _format(item: ReportItem) -> str:
    priority = item["priority"]
    total = priority["priority_score"]
    label = f"{total:.1f}" if total is not None else "needs_review"
    sources = ",".join(sorted({ref["source"] for ref in item["sources"]})) or "-"
    packages = ",".join(
        sorted({f"{affected['ecosystem']}:{affected['package']}" for affected in item["affected"]})
    ) or "-"
    kev = {True: "true", False: "false", None: "unknown"}[item["kev"]]
    return (
        f"{item['canonical_id']:<18} {label:<13} kev={kev:<7} "
        f"sources={sources:<24} packages={packages}"
    )


def build_adapters(
    environ: Mapping[str, str] | None = None,
) -> tuple[dict[str, Any], dict[str, str]]:
    """Instantiate the adapters that are importable; report the rest by name."""
    environ = os.environ if environ is None else environ
    available: dict[str, Any] = {}
    missing: dict[str, str] = {}
    for source, (module_name, class_name) in ADAPTERS.items():
        try:
            module = importlib.import_module(module_name)
        except ImportError as error:
            missing[source] = f"adapter module not available: {error}"
            continue
        factory = getattr(module, class_name, None)
        if factory is None:
            missing[source] = f"{module_name} has no {class_name}"
            continue
        options: dict[str, Any] = {}
        if source == "ghsa" and environ.get("GITHUB_TOKEN"):
            options["token"] = environ["GITHUB_TOKEN"]
        if source == "nvd" and environ.get("NVD_API_KEY"):
            options["api_key"] = environ["NVD_API_KEY"]
        try:
            available[source] = factory(**options)
        except TypeError:
            available[source] = factory()
    return available, missing


def _database(args: argparse.Namespace) -> Path:
    path = Path(args.db) if args.db else Path(DEFAULT_DATABASE)
    if str(path.parent) not in ("", "."):
        path.parent.mkdir(parents=True, exist_ok=True)
    return path


def _sources(values: Sequence[str] | None) -> list[str]:
    if not values:
        return list(ALL_SOURCES)
    chosen: set[str] = set()
    for value in values:
        chosen.update(ALL_SOURCES if value == "all" else [value])
    return [source for source in ALL_SOURCES if source in chosen]


def _cmd_demo(args: argparse.Namespace) -> int:
    raw = json.loads(args.input.read_text(encoding="utf-8"))
    if not isinstance(raw, list) or not all(isinstance(record, dict) for record in raw):
        raise ValueError("fixture must contain an array of SourceRecord objects")
    report = build_report(aggregate(raw), generated_at=now())
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output is None:
        print(text, end="")
    else:
        args.output.write_text(text, encoding="utf-8")
    return 0


def _print_sync(result: SyncResult, *, as_json: bool) -> None:
    if as_json:
        print(json.dumps(result.as_dict(), ensure_ascii=False, indent=2))
        return
    for outcome in result.outcomes:
        if outcome.status == "ok":
            summary = outcome.summary or {}
            print(
                f"{outcome.source:<9} ok           inserted={summary.get('inserted', 0)} "
                f"updated={summary.get('updated', 0)} removed={summary.get('removed', 0)} "
                f"unchanged={summary.get('unchanged', 0)}"
            )
        elif outcome.status == "skipped":
            print(f"{outcome.source:<9} skipped      {outcome.note or ''}".rstrip())
        else:
            error = outcome.error or {}
            print(
                f"{outcome.source:<9} {outcome.status:<12} kind={error.get('kind')} "
                f"retryable={error.get('retryable')} {error.get('message')}"
            )
    counts = result.counts
    print(
        f"\nsync until {result.until}: {counts['ok']} ok, {counts['failed']} failed, "
        f"{counts['unavailable']} unavailable, {counts['skipped']} skipped"
    )


def _cmd_sync(args: argparse.Namespace) -> int:
    until = utc_timestamp(args.until) if args.until else now()
    adapters, missing = build_adapters()
    with Repository(_database(args)) as repository:
        result = run_sync(
            repository,
            adapters=adapters,
            unavailable=missing,
            packages=args.package or [],
            ecosystem=args.ecosystem,
            sources=_sources(args.source),
            cve_ids=args.cve or [],
            cve_limit=args.nvd_limit,
            until=until,
        )
    _print_sync(result, as_json=args.json)
    return result.exit_code()


def _cmd_query(args: argparse.Namespace) -> int:
    with Repository(_database(args)) as repository:
        items = repository.query(ecosystem=args.ecosystem, package=args.package)
    report = build_report(items, generated_at=now())
    if args.limit:
        report["items"] = report["items"][: args.limit]
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0
    if not report["items"]:
        print("no vulnerabilities matched")
        return 0
    for item in report["items"]:
        print(_format(item))
    return 0


def _cmd_export(args: argparse.Namespace) -> int:
    with Repository(_database(args)) as repository:
        items = repository.query(ecosystem=args.ecosystem, package=args.package)
    report = build_report(items, generated_at=now())
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(report['items'])} item(s) to {args.output}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m vuln_aggregator",
        description="Aggregate OSV, GHSA, NVD, CISA KEV and CNNVD advisories.",
    )
    parser.add_argument("--version", action="version", version="vuln-aggregator 0.1.0.dev0")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    demo = commands.add_parser("demo", help="run the offline fixture pipeline")
    demo.add_argument("--input", type=Path, default=Path("tests/fixtures/source-records.json"))
    demo.add_argument("--output", type=Path)
    demo.set_defaults(handler=_cmd_demo)

    sync = commands.add_parser("sync", help="fetch sources into the SQLite store")
    sync.add_argument("--db", help=f"SQLite path, default {DEFAULT_DATABASE}")
    sync.add_argument("--source", action="append", choices=["all", *ALL_SOURCES])
    sync.add_argument("--ecosystem", default="PyPI")
    sync.add_argument("--package", action="append", help="PyPI package, repeatable")
    sync.add_argument("--cve", action="append", help="explicit CVE id for NVD, repeatable")
    sync.add_argument("--nvd-limit", type=int, default=25, help="how many known CVEs NVD may query")
    sync.add_argument("--until", help="freeze the batch timestamp (ISO 8601)")
    sync.add_argument("--json", action="store_true")
    sync.set_defaults(handler=_cmd_sync)

    query = commands.add_parser("query", help="list aggregated vulnerabilities")
    query.add_argument("--db")
    query.add_argument("--ecosystem")
    query.add_argument("--package")
    query.add_argument("--limit", type=int)
    query.add_argument("--json", action="store_true")
    query.set_defaults(handler=_cmd_query)

    export = commands.add_parser("export", help="write the scored JSON report")
    export.add_argument("--db")
    export.add_argument("--ecosystem")
    export.add_argument("--package")
    export.add_argument("--output", type=Path, default=Path("report.json"))
    export.set_defaults(handler=_cmd_export)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.handler(args)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        print(f"{args.command}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
