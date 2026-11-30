"""An in-memory baseline for merging valid fixture records by explicit IDs."""

import re
from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime

from .models import SourceRecord, Vulnerability

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")


def identifiers(record: SourceRecord) -> set[str]:
    return {value.strip().upper() for value in [record["source_id"], *record["aliases"]] if value.strip()}


def cves(record_ids: set[str]) -> set[str]:
    return {value for value in record_ids if CVE.fullmatch(value)}


def as_vulnerability(
    records: list[SourceRecord], canonical_id: str | None, warnings: list[str]
) -> Vulnerability:
    refs = [{"source": record["source"], "source_id": record["source_id"]} for record in records]
    aliases = set().union(*(identifiers(record) for record in records))
    if canonical_id is None:
        first = records[0]
        canonical_id = f"{first['source']}:{first['source_id']}"
    aliases.discard(canonical_id)
    return {
        "canonical_id": canonical_id,
        "aliases": sorted(aliases),
        "sources": refs,
        "affected": [entry | ref for record, ref in zip(records, refs) for entry in record["affected"]],
        "cvss": [entry | ref for record, ref in zip(records, refs) for entry in record["cvss"]],
        "references": sorted({url for record in records for url in record["references"]}),
        "kev": None,
        "kev_as_of": None,
        "warnings": warnings,
    }


def aggregate(records: Iterable[SourceRecord]) -> list[Vulnerability]:
    latest: dict[tuple[str, str], SourceRecord] = {}
    for record in records:
        key = (record["source"], record["source_id"])
        previous = latest.get(key)
        previous_time = previous["updated_at"] if previous else None
        current_time = record["updated_at"]
        if previous_time and (not current_time or datetime.fromisoformat(current_time) < datetime.fromisoformat(previous_time)):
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

    return sorted(results, key=lambda item: item["canonical_id"])
