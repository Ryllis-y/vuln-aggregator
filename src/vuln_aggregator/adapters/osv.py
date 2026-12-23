"""OSV package-query adapter for PyPI and npm."""

import re
from typing import Any

from ..models import (
    AffectedPackage, Cvss, Event, EventRange, ExpressionRange, SourceBatch, SourceRecord, SyncScope,
    normalize_package,
)
from ._common import (
    JsonClient, JsonRequest, add_record, invalid, object_list,
    optional_text, package_ecosystem, package_targets, required_text, snapshot, strings,
)

QUERY_URL = "https://api.osv.dev/v1/query"
EVENT_KEYS = ("introduced", "fixed", "last_affected", "limit")


def _affected(raw: dict[str, Any]) -> AffectedPackage | None:
    package = raw.get("package")
    if package is None:
        return None
    if not isinstance(package, dict):
        raise ValueError("Invalid affected package")
    ecosystem = package_ecosystem(required_text(package.get("ecosystem")))
    if ecosystem is None:
        return None
    ranges: list[EventRange | ExpressionRange] = []
    fixed_versions: set[str] = set()
    for item in object_list(raw.get("ranges", [])):
        if item.get("type") not in {"ECOSYSTEM", "SEMVER"}:
            continue
        events: list[Event] = []
        for event in object_list(item.get("events", [])):
            if len(event) != 1:
                raise ValueError("Invalid OSV version event")
            key, version = next(iter(event.items()))
            if key not in EVENT_KEYS:
                raise ValueError("Unknown OSV version event")
            value = required_text(version)
            if key == "introduced":
                events.append({"introduced": value})
            elif key == "fixed":
                events.append({"fixed": value})
                fixed_versions.add(value)
            elif key == "last_affected":
                events.append({"last_affected": value})
            else:
                events.append({"limit": value})
        if events:
            ranges.append({"kind": "events", "events": events})
    for version in strings(raw.get("versions", [])):
        ranges.append({"kind": "expression", "expression": f"=={version}"})
    return {
        "ecosystem": ecosystem, "package": normalize_package(required_text(package.get("name")), ecosystem),
        "ranges": ranges, "fixed_versions": sorted(fixed_versions),
    }


def _severity(raw: dict[str, Any]) -> list[Cvss]:
    metrics: list[Cvss] = []
    for entry in object_list(raw.get("severity", [])):
        kind = entry.get("type")
        if kind not in {"CVSS_V2", "CVSS_V3", "CVSS_V4"}:
            continue
        vector = required_text(entry.get("score"))
        match = re.match(r"CVSS:(\d+\.\d+)/", vector)
        version = match.group(1) if match else "2.0" if kind == "CVSS_V2" else None
        metrics.append({"version": version, "vector": vector, "score": None})
    return metrics


def _normalize(raw: dict[str, Any]) -> SourceRecord:
    affected = [_affected(entry) for entry in object_list(raw.get("affected", []))]
    references: set[str] = set()
    fixes: set[str] = set()
    for item in object_list(raw.get("references", [])):
        url = required_text(item.get("url"))
        references.add(url)
        if item.get("type") == "FIX":
            fixes.add(url)
    record: SourceRecord = {
        "source": "osv", "source_id": required_text(raw.get("id")),
        "aliases": sorted({value.upper() for value in strings(raw.get("aliases", []))}),
        "affected": [entry for entry in affected if entry is not None], "cvss": _severity(raw),
        "references": sorted(references),
        "updated_at": required_text(raw.get("modified")), "withdrawn_at": optional_text(raw.get("withdrawn")),
    }
    if fixes:
        record["fix_references"] = sorted(fixes)
    return record


class OsvAdapter:
    def __init__(self, request: JsonRequest | None = None):
        self._request = request if request is not None else JsonClient("osv")

    def fetch(self, scope: SyncScope) -> SourceBatch:
        records: dict[str, SourceRecord] = {}
        ecosystem, packages = package_targets("osv", scope)
        for package in packages:
            body: dict[str, Any] = {"package": {"ecosystem": ecosystem, "name": package}}
            tokens: set[str] = set()
            while True:
                response, _ = self._request(QUERY_URL, body=body)
                if not isinstance(response, dict) or (response and not {"vulns", "next_page_token"}.intersection(response)):
                    raise invalid("osv", "Unexpected query response")
                try:
                    for advisory in object_list(response.get("vulns", [])):
                        add_record("osv", records, _normalize(advisory))
                    token = optional_text(response.get("next_page_token"))
                except (ValueError, TypeError) as error:
                    raise invalid("osv", str(error)) from error
                if not token:
                    break
                if token in tokens:
                    raise invalid("osv", "Repeated page token")
                tokens.add(token)
                body["page_token"] = token
        return snapshot("osv", scope, records)
