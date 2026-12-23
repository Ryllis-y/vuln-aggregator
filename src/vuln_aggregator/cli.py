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
import tempfile
from contextlib import nullcontext
from pathlib import Path
from time import perf_counter
from typing import Any, Mapping, Sequence
from urllib.parse import quote

from .merge import aggregate
from .models import Report, ReportItem, Vulnerability, normalize_ecosystem, normalize_package, utc_timestamp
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
        + "".join(f"\n    fix_pr={url}" for url in item["fix_prs"])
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
                f"retryable={error.get('retryable')} {_redact(error.get('message'))}"
            )
    counts = result.counts
    print(
        f"\nsync until {result.until}: {counts['ok']} ok, {counts['failed']} failed, "
        f"{counts['unavailable']} unavailable, {counts['skipped']} skipped"
    )


def _redact(value: Any) -> Any:
    """Don't persist credentials from an adapter exception or diagnostic."""
    if isinstance(value, str):
        for key in ("GITHUB_TOKEN", "NVD_API_KEY"):
            secret = os.environ.get(key)
            if secret:
                value = value.replace(secret, "[redacted]")
        return value
    if isinstance(value, list):
        return [_redact(item) for item in value]
    if isinstance(value, dict):
        return {key: _redact(item) for key, item in value.items()}
    return value


def _write_report(path: Path, report: Report) -> None:
    """Replace a report only after its entire JSON document is written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         delete=False) as stream:
            temp = Path(stream.name)
            json.dump(report, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        temp.replace(path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def _resolve_fix_prs(repository: Repository, args: argparse.Namespace) -> None:
    from .adapters.github_pr import resolve_fix_prs

    ecosystem = normalize_ecosystem(args.ecosystem)
    packages = {normalize_package(p, ecosystem) for p in args.package or []}
    cves = {c.strip().upper() for c in args.cve or []}
    commits = set()
    for item in repository.query():
        if not item["fix_commits"]:
            continue
        if packages or cves:
            in_scope = any(a["ecosystem"] == ecosystem and a["package"] in packages for a in item["affected"])
            if not in_scope and item["canonical_id"] not in cves:
                continue
        commits.update(item["fix_commits"])
    pending = repository.pending_fix_commits(commits)
    pairs, warning = resolve_fix_prs(pending)
    repository.cache_fix_prs(pairs)
    if warning:
        print(f"fix PR lookup incomplete: {warning}", file=sys.stderr)
    if not args.json:
        resolved = sum(pr is not None for pr in pairs.values())
        print(f"fix PR lookup: {resolved} resolved, {len(commits) - len(pending)} cached")


def _sync_run(args: argparse.Namespace, *, daily: bool) -> int:
    started, clock = now(), perf_counter()
    path = _database(args)
    log = Path(args.log_file) if args.log_file else None
    report_paths = {}
    if daily:
        ecosystem = normalize_ecosystem(args.ecosystem)
        for name in args.package:
            name = normalize_package(name, ecosystem)
            report_paths[name] = Path(args.report_dir) / (
                f"{quote(ecosystem, safe='')}-{quote(name, safe='')}.json"
            )
    destinations = [path, *report_paths.values()] + ([log] if log else [])
    if len({str(p.resolve()).casefold() for p in destinations}) != len(destinations):
        raise ValueError("database, log and report paths must be distinct")
    if log:
        log.parent.mkdir(parents=True, exist_ok=True)
    # Open the log before fetching; an unwritable log must not silently leave
    # an unrecorded run. One line records actual wall-clock timestamps, while
    # --until is only a logical cutoff (useful for offline fixtures).
    with log.open("a", encoding="utf-8") if log else nullcontext(None) as stream:
        result = None
        reports = []
        error = None
        code = 1
        until = None
        try:
            until = utc_timestamp(args.until) if args.until else now()
            if args.nvd_limit < 0:
                raise ValueError("--nvd-limit must be non-negative")
            adapters, missing = (args.adapter_factory or build_adapters)()
            with Repository(path) as repository:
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
                code = result.exit_code()
                if args.resolve_fix_prs and code == 0:
                    _resolve_fix_prs(repository, args)
                if daily and code == 0:
                    for name, target in report_paths.items():
                        report = build_report(
                            repository.query(ecosystem=ecosystem, package=name),
                            generated_at=now(),
                        )
                        _write_report(target, report)
                        reports.append({"package": name, "path": str(target), "items": len(report["items"])})
            if args.json:
                print(json.dumps(_redact(result.as_dict()), ensure_ascii=False, indent=2))
            else:
                _print_sync(result, as_json=False)
                if daily:
                    for report in reports:
                        print(f"wrote {report['items']} item(s) to {report['path']}")
                    if code:
                        print("sync incomplete; previous reports retained")
        except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as exc:
            code, error = 1, _redact(str(exc))
            print(f"{args.command}: {error}", file=sys.stderr)
        finally:
            if stream is not None:
                entry = {
                    "schema_version": "1.0", "command": args.command,
                    "mode": "offline_fixture" if args.adapter_factory else "live",
                    "trigger": args.trigger, "started_at": started, "finished_at": now(),
                    "duration_seconds": round(perf_counter() - clock, 6),
                    "exit_code": code, "until": until,
                    "ecosystem": args.ecosystem, "packages": args.package or [],
                    "requested_sources": _sources(args.source),
                    "sources": result.as_dict()["sources"] if result else [],
                    "reports": reports, "error": error,
                }
                stream.write(json.dumps(_redact(entry), ensure_ascii=False) + "\n")
                stream.flush()
        return code


def _cmd_sync(args: argparse.Namespace) -> int:
    return _sync_run(args, daily=False)


def _cmd_daily(args: argparse.Namespace) -> int:
    return _sync_run(args, daily=True)


def _cmd_query(args: argparse.Namespace) -> int:
    with Repository(_database(args)) as repository:
        items = repository.query(ecosystem=args.ecosystem, package=args.package)
    if args.only_fix_prs:
        items = [item for item in items if item["fix_prs"]]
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
    if args.output.resolve() == _database(args).resolve():
        raise ValueError("report must not overwrite the database")
    with Repository(_database(args)) as repository:
        items = repository.query(ecosystem=args.ecosystem, package=args.package)
    if args.only_packages:
        items = [item for item in items if item["affected"]]
    if args.only_fix_prs:
        items = [item for item in items if item["fix_prs"]]
    report = build_report(items, generated_at=now())
    _write_report(args.output, report)
    print(f"wrote {len(report['items'])} item(s) to {args.output}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m vuln_aggregator",
        description="Aggregate OSV, GHSA, NVD, CISA KEV and CNNVD advisories.",
    )
    parser.add_argument("--version", action="version", version="vuln-aggregator 0.1.0")
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")

    demo = commands.add_parser("demo", help="run the offline fixture pipeline")
    demo.add_argument("--input", type=Path, default=Path("tests/fixtures/source-records.json"))
    demo.add_argument("--output", type=Path)
    demo.set_defaults(handler=_cmd_demo)

    for command, handler, help_text in (
        ("sync", _cmd_sync, "fetch sources into the SQLite store"),
        ("daily", _cmd_daily, "sync, append a JSONL run log, and export each requested package"),
    ):
        sync = commands.add_parser(command, help=help_text)
        sync.add_argument("--db", help=f"SQLite path, default {DEFAULT_DATABASE}")
        sync.add_argument("--source", action="append", choices=["all", *ALL_SOURCES])
        sync.add_argument("--ecosystem", default="PyPI")
        sync.add_argument("--package", action="append", required=command == "daily", help="package, repeatable")
        sync.add_argument("--cve", action="append", help="explicit CVE id for NVD, repeatable")
        sync.add_argument("--nvd-limit", type=int, default=25, help="how many known CVEs NVD may query")
        sync.add_argument("--resolve-fix-prs", action="store_true",
                          help="check up to 20 tagged fix commits against GitHub and cache matching merged PRs")
        sync.add_argument("--until", help="freeze the logical batch timestamp (ISO 8601)")
        sync.add_argument("--json", action="store_true")
        sync.add_argument("--log-file", type=Path, default=Path("data/sync-runs.jsonl") if command == "daily" else None)
        sync.add_argument("--trigger", choices=["manual", "scheduled"], default="manual")
        if command == "daily":
            sync.add_argument("--report-dir", type=Path, default=Path("data/reports"))
        sync.set_defaults(handler=handler)

    query = commands.add_parser("query", help="list aggregated vulnerabilities")
    query.add_argument("--db")
    query.add_argument("--ecosystem")
    query.add_argument("--package")
    query.add_argument("--limit", type=int)
    query.add_argument("--json", action="store_true")
    query.add_argument("--only-fix-prs", action="store_true", help="only show vulnerabilities with a fix PR")
    query.set_defaults(handler=_cmd_query)

    export = commands.add_parser("export", help="write the scored JSON report")
    export.add_argument("--db")
    export.add_argument("--ecosystem")
    export.add_argument("--package")
    export.add_argument("--only-packages", action="store_true", help="exclude catalog-only vulnerabilities")
    export.add_argument("--only-fix-prs", action="store_true", help="only export vulnerabilities with a fix PR")
    export.add_argument("--output", type=Path, default=Path("report.json"))
    export.set_defaults(handler=_cmd_export)
    return parser


def main(argv: Sequence[str] | None = None, *, adapter_factory=None) -> int:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    args.adapter_factory = adapter_factory
    try:
        return args.handler(args)
    except (OSError, ValueError, KeyError, TypeError, sqlite3.Error) as error:
        print(f"{args.command}: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
