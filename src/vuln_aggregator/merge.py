"""Deterministic explicit-alias merging with source evidence and KEV state."""

import json
import re
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime

from .fix_links import github_fix_url
from .models import SourceBatch, SourceRecord, Vulnerability, normalize_record, utc_timestamp

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def identifiers(record: SourceRecord) -> set[str]:
    return {value.strip().upper() for value in [record["source_id"], *record["aliases"]] if value.strip()}


def cves(record_ids: set[str]) -> set[str]:
    return {value for value in record_ids if CVE.fullmatch(value)}


def _revision_key(item: SourceRecord) -> tuple[str, list[str]]:
    """Prefer enriched evidence only when the original revision is identical."""
    core = {key: value for key, value in item.items() if key != "fix_references"}
    return json.dumps(core, sort_keys=True), item.get("fix_references", [])


def as_vulnerability(
    records: list[SourceRecord], canonical_id: str | None, warnings: list[str]
) -> Vulnerability:
    refs = [{"source": record["source"], "source_id": record["source_id"]} for record in records]
    aliases = set().union(*(identifiers(record) for record in records))
    if canonical_id is None:
        first = records[0]
        canonical_id = f"{first['source']}:{first['source_id']}"
    aliases.discard(canonical_id)
    fixes = sorted({
        url for record in records for raw in record.get("fix_references", [])
        if (url := github_fix_url(raw)) is not None
    })
    return {
        "canonical_id": canonical_id,
        "aliases": sorted(aliases),
        "sources": refs,
        "affected": [entry | ref for record, ref in zip(records, refs) for entry in record["affected"]],
        "cvss": [entry | ref for record, ref in zip(records, refs) for entry in record["cvss"]],
        "references": sorted({url for record in records for url in record["references"]}),
        "fix_prs": [url for url in fixes if url.rsplit("/", 2)[1] == "pull"],
        "fix_commits": [url for url in fixes if url.rsplit("/", 2)[1] == "commit"],
        "kev": None,
        "kev_as_of": None,
        "warnings": sorted(set(warnings) | evidence_warnings(records)),
    }


def aggregate(
    records: Iterable[SourceRecord], *, kev_snapshot: SourceBatch | None = None
) -> list[Vulnerability]:
    records = list(records)
    if kev_snapshot is not None:
        if kev_snapshot["source"] != "cisa_kev" or kev_snapshot["mode"] != "snapshot":
            raise ValueError("KEV state requires a complete CISA KEV snapshot")
        # A complete catalog supersedes KEV evidence from older overlapping scopes.
        records = [record for record in records if record["source"] != "cisa_kev"]
        records.extend(kev_snapshot["records"])
    latest: dict[tuple[str, str], SourceRecord] = {}
    for raw in records:
        record = normalize_record(raw)
        key = (record["source"], record["source_id"])
        previous = latest.get(key)
        previous_time = previous["updated_at"] if previous else None
        current_time = record["updated_at"]
        if previous_time and (not current_time or datetime.fromisoformat(current_time) < datetime.fromisoformat(previous_time)):
            continue
        if previous and current_time == previous_time and _revision_key(record) < _revision_key(previous):
            continue
        latest[key] = record

    valid = [latest[key] for key in sorted(latest) if latest[key]["withdrawn_at"] is None]
    ids = [identifiers(record) for record in valid]
    by_identifier: dict[str, list[int]] = defaultdict(list)
    for index, aliases in enumerate(ids):
        for alias in aliases:
            by_identifier[alias].append(index)

    visited_records: set[int] = set()
    visited_ids: set[str] = set()
    results = []
    for index in range(len(valid)):
        if index in visited_records:
            continue
        pending = [index]
        visited_records.add(index)
        connected = []
        while pending:
            member = pending.pop()
            connected.append(member)
            for alias in ids[member] - visited_ids:
                visited_ids.add(alias)
                for other in by_identifier[alias]:
                    if other not in visited_records:
                        visited_records.add(other)
                        pending.append(other)

        ordered = sorted(connected)
        cve_ids = set().union(*(cves(ids[n]) for n in ordered))
        if len(cve_ids) <= 1:
            results.append(as_vulnerability([valid[n] for n in ordered], next(iter(cve_ids), None), []))
            continue

        # Keep explicit CVE groups separate when an alias chain links conflicting IDs.
        groups: dict[tuple[str, ...], list[int]] = defaultdict(list)
        for member in ordered:
            specific = cves(ids[member])
            record = valid[member]
            group_key = (next(iter(specific)),) if len(specific) == 1 else (record["source"], record["source_id"])
            groups[group_key].append(member)

        alias_owners: dict[str, int] = defaultdict(int)
        for members in groups.values():
            for alias in set().union(*(ids[member] for member in members)):
                alias_owners[alias] += 1

        for key, members in groups.items():
            canonical_id = key[0] if len(key) == 1 else None
            result = as_vulnerability([valid[member] for member in members], canonical_id, ["conflicting_cve_aliases"])
            result["aliases"] = [alias for alias in result["aliases"] if alias_owners[alias] == 1 and not CVE.fullmatch(alias)]
            results.append(result)

    if kev_snapshot is not None:
        apply_kev_state(results, kev_snapshot)
    return sorted(results, key=lambda item: item["canonical_id"])


def evidence_warnings(records: list[SourceRecord]) -> set[str]:
    """Flag differing comparable evidence; never equate events and expressions."""
    fixed: dict[tuple[str, str], set[str]] = defaultdict(set)
    ranges: dict[tuple[str, str, str], set[str]] = defaultdict(set)
    scores: dict[str, set[float]] = defaultdict(set)
    vectors: dict[str, set[str]] = defaultdict(set)
    for record in records:
        for item in record["affected"]:
            key = (item["ecosystem"], item["package"])
            if item["fixed_versions"]:
                fixed[key].add(json.dumps(sorted(item["fixed_versions"])))
            for kind in {entry["kind"] for entry in item["ranges"]}:
                values = sorted(json.dumps(entry, sort_keys=True) for entry in item["ranges"] if entry["kind"] == kind)
                ranges[(*key, kind)].add(json.dumps(values))
        for metric in record["cvss"]:
            if metric["version"] is not None:
                if metric["score"] is not None:
                    scores[metric["version"]].add(metric["score"])
                if metric["vector"] is not None:
                    vectors[metric["version"]].add(metric["vector"])
    return {
        warning for warning, groups in (
            ("conflicting_fixed_versions", fixed),
            ("differing_version_ranges", ranges),
            ("conflicting_cvss_scores", scores),
            ("conflicting_cvss_vectors", vectors),
        ) if any(len(values) > 1 for values in groups.values())
    }


def apply_kev_state(results: list[Vulnerability], snapshot: SourceBatch) -> None:
    known: set[str] = set()
    uncertain: set[str] = set()
    for raw in snapshot["records"]:
        record = normalize_record(raw)
        if record["withdrawn_at"] is not None:
            continue
        values = cves(identifiers(record))
        if len(values) == 1:
            known.update(values)
        else:
            uncertain.update(values)
    as_of = utc_timestamp(snapshot["through"])
    for item in results:
        # Conflicted multi-CVE records have an internal ID and no confirmed CVE.
        values = cves({item["canonical_id"], *item["aliases"]})
        if values:
            item["kev"] = True if values & known else None if values & uncertain else False
            item["kev_as_of"] = as_of
