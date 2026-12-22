"""Sync orchestration (member C): order, isolation and failure accounting.

A run is best effort: one source failing must not roll back another one.  The
repository commits each batch (or nothing) on its own, so a failure leaves that
source's previous rows and checkpoint untouched.

Sources fall into three scope shapes, all defined by the shared contract:

* package sources (OSV, GHSA) query the configured PyPI packages;
* catalog sources (CNNVD, CISA KEV) are global and ignore the package filter;
* NVD is queried per CVE, using the CVE ids the other sources just produced.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from time import perf_counter
from typing import Mapping, Sequence

from .merge import CVE
from .models import ImportSummary, SourceAdapter, SourceFetchError, SyncScope, normalize_ecosystem, normalize_package
from .storage import Repository

PACKAGE_SOURCES = ("osv", "ghsa")
CATALOG_SOURCES = ("cnnvd", "cisa_kev")
CVE_SOURCES = ("nvd",)
ALL_SOURCES = PACKAGE_SOURCES + CATALOG_SOURCES + CVE_SOURCES


def now() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def package_scope(ecosystem: str, packages: Sequence[str], *, until: str) -> SyncScope:
    ecosystem = normalize_ecosystem(ecosystem)
    wanted = sorted({normalize_package(name, ecosystem) for name in packages if name.strip()})
    return {
        "scope_key": f"pkg:{ecosystem}:{'+'.join(wanted)}",
        "ecosystem": ecosystem,
        "packages": wanted,
        "cve_ids": [],
        "since": None,
        "until": until,
    }


def catalog_scope(source: str, *, until: str) -> SyncScope:
    return {
        "scope_key": f"catalog:{source}",
        "ecosystem": "PyPI",
        "packages": [],
        "cve_ids": [],
        "since": None,
        "until": until,
    }


def cve_scope(cve_ids: Sequence[str], *, until: str) -> SyncScope:
    return {
        "scope_key": "cve-set",
        "ecosystem": "PyPI",
        "packages": [],
        "cve_ids": sorted({value.strip().upper() for value in cve_ids if value.strip()}),
        "since": None,
        "until": until,
    }


def collect_cves(repository: Repository, limit: int | None = None) -> list[str]:
    """CVE ids already known to the aggregated store.

    Package evidence comes first: after a KEV snapshot the store holds ~1.8k
    KEV-only CVEs, and querying NVD alphabetically would spend the whole rate
    budget on entries that no package scope asked for.
    """
    package_evidence: dict[str, bool] = {}
    for item in repository.query():
        has_package = bool(item["affected"])
        for value in [item["canonical_id"], *item["aliases"]]:
            if CVE.fullmatch(value):
                package_evidence[value] = package_evidence.get(value, False) or has_package
    ordered = sorted(package_evidence, key=lambda cve: (not package_evidence[cve], cve))
    return ordered[:limit] if limit is not None else ordered


@dataclass(frozen=True)
class Outcome:
    source: str
    status: str  # "ok" | "failed" | "unavailable" | "skipped"
    summary: ImportSummary | None = None
    error: dict[str, object] | None = None
    note: str | None = None
    scope_key: str | None = None
    since: str | None = None
    through: str | None = None
    duration_seconds: float | None = None

    def as_dict(self) -> dict[str, object]:
        return {
            "source": self.source,
            "status": self.status,
            "summary": self.summary,
            "error": self.error,
            "note": self.note,
            "scope_key": self.scope_key,
            "since": self.since,
            "through": self.through,
            "duration_seconds": self.duration_seconds,
        }


@dataclass
class SyncResult:
    outcomes: list[Outcome] = field(default_factory=list)
    until: str | None = None

    @property
    def counts(self) -> dict[str, int]:
        counts = {"ok": 0, "failed": 0, "unavailable": 0, "skipped": 0}
        for outcome in self.outcomes:
            counts[outcome.status] = counts.get(outcome.status, 0) + 1
        return counts

    def exit_code(self) -> int:
        """0 everything ran, 1 any source failed or is unavailable.

        The CLI contract reserves 2 for argument errors, so a total failure is
        still a runtime failure (1) and not a usage error.
        """
        counts = self.counts
        return 0 if counts["failed"] + counts["unavailable"] == 0 else 1

    def as_dict(self) -> dict[str, object]:
        return {
            "until": self.until,
            "sources": [outcome.as_dict() for outcome in self.outcomes],
        }


def _apply(repository: Repository, source: str, adapter: SourceAdapter, scope: SyncScope) -> Outcome:
    started = perf_counter()
    previous = None
    try:
        previous = repository.get_sync_state(source, scope["scope_key"])
        scope = {**scope, "since": previous["through"] if previous else None}
        batch = adapter.fetch(scope)
        if batch["source"] != source or batch["scope_key"] != scope["scope_key"]:
            raise ValueError("Adapter returned a different source or scope_key")
        summary = repository.apply_batch(batch)
    except SourceFetchError as error:
        outcome = Outcome(
            source=source,
            status="failed",
            error={"kind": error.kind, "retryable": error.retryable, "message": error.message},
        )
    except (ValueError, KeyError, TypeError) as error:
        outcome = Outcome(
            source=source,
            status="failed",
            error={"kind": "invalid_response", "retryable": False, "message": str(error)},
        )
    except sqlite3.Error as error:
        outcome = Outcome(
            source=source,
            status="failed",
            error={"kind": "storage", "retryable": False, "message": str(error)},
        )
    else:
        outcome = Outcome(source=source, status="ok", summary=summary)
    # Failed writes are rolled back by Repository; record the actual retained
    # checkpoint, not the requested until timestamp.
    try:
        after = repository.get_sync_state(source, scope["scope_key"])
    except sqlite3.Error:
        after = None
    return replace(outcome, scope_key=scope["scope_key"],
                   since=previous["through"] if previous else None,
                   through=after["through"] if after else None,
                   duration_seconds=round(perf_counter() - started, 6))


def run_sync(
    repository: Repository,
    *,
    adapters: Mapping[str, SourceAdapter],
    unavailable: Mapping[str, str] | None = None,
    packages: Sequence[str] = (),
    ecosystem: str = "PyPI",
    sources: Sequence[str] = ALL_SOURCES,
    cve_ids: Sequence[str] = (),
    cve_limit: int | None = 25,
    until: str | None = None,
) -> SyncResult:
    """Fetch every requested source, isolating failures, and record checkpoints."""
    unknown = sorted(set(sources) - set(ALL_SOURCES))
    if unknown:
        raise ValueError(f"Unknown source(s): {', '.join(unknown)}")
    until = until or now()
    requested = [source for source in ALL_SOURCES if source in set(sources)]
    wanted_packages = [name for name in packages if name.strip()]
    result = SyncResult(until=until)
    missing = unavailable or {}

    for source in requested:
        adapter = adapters.get(source)
        if adapter is None:
            result.outcomes.append(Outcome(
                source=source,
                status="unavailable",
                error={
                    "kind": "unavailable",
                    "retryable": False,
                    "message": missing.get(source, "adapter is not implemented yet"),
                },
            ))
            continue

        if source in PACKAGE_SOURCES:
            if not wanted_packages:
                result.outcomes.append(Outcome(
                    source=source, status="skipped", note="no package in scope"
                ))
                continue
            scope = package_scope(ecosystem, wanted_packages, until=until)
        elif source in CVE_SOURCES:
            explicit = [value.strip().upper() for value in cve_ids if value.strip()]
            discovered = [
                value for value in collect_cves(repository, cve_limit) if value not in explicit
            ]
            wanted = explicit + discovered
            if not wanted:
                result.outcomes.append(Outcome(
                    source=source, status="skipped", note="no CVE id to look up"
                ))
                continue
            scope = cve_scope(wanted, until=until)
        else:
            scope = catalog_scope(source, until=until)

        result.outcomes.append(_apply(repository, source, adapter, scope))

    return result
