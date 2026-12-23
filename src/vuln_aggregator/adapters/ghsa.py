"""GitHub Advisory package-query adapter for PyPI and npm."""

import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlencode, urlsplit

from ..models import AffectedPackage, Cvss, SourceBatch, SourceRecord, SyncScope, normalize_package
from ._common import (
    JsonClient, JsonRequest, add_record, invalid, object_list,
    optional_text, package_ecosystem, package_targets, required_text, snapshot, strings,
)

ADVISORIES_URL = "https://api.github.com/advisories"
GITHUB_ECOSYSTEM = {"PyPI": "pip", "npm": "npm"}
NEXT_LINK = re.compile(r'<([^>]+)>\s*;\s*rel="next"', flags=re.IGNORECASE)


def _next_page(headers: Mapping[str, str]) -> str | None:
    links = next((value for key, value in headers.items() if key.casefold() == "link"), "")
    match = NEXT_LINK.search(links)
    if not match:
        return None
    url = match.group(1)
    target = urlsplit(url)
    if (target.scheme, target.netloc, target.path) != ("https", "api.github.com", "/advisories") or target.fragment:
        raise invalid("ghsa", "Unexpected pagination URL")
    return url


def _affected(raw: dict[str, Any]) -> AffectedPackage | None:
    package = raw.get("package")
    if not isinstance(package, dict):
        raise ValueError("Invalid affected package")
    ecosystem = required_text(package.get("ecosystem"))
    if ecosystem.strip().casefold() == "pip":
        ecosystem = "PyPI"
    ecosystem = package_ecosystem(ecosystem)
    if ecosystem is None:
        return None
    vulnerable = optional_text(raw.get("vulnerable_version_range"))
    fixed = optional_text(raw.get("first_patched_version"))
    return {
        "ecosystem": ecosystem, "package": normalize_package(required_text(package.get("name")), ecosystem),
        "ranges": [{"kind": "expression", "expression": vulnerable}] if vulnerable else [],
        "fixed_versions": [fixed] if fixed else [],
    }


def _metric(data: Any) -> Cvss | None:
    if data is None:
        return None
    if not isinstance(data, dict):
        raise ValueError("Invalid CVSS metric")
    vector = optional_text(data.get("vector_string"))
    score = data.get("score")
    if score is not None and (type(score) not in (int, float) or not 0 <= score <= 10):
        raise ValueError("Invalid CVSS score")
    if not vector and score in (None, 0):
        return None
    match = re.match(r"CVSS:(\d+\.\d+)/", vector or "")
    return {"version": match.group(1) if match else None, "vector": vector, "score": score}


def _normalize(raw: dict[str, Any]) -> SourceRecord:
    ghsa_id = required_text(raw.get("ghsa_id")).upper()
    aliases = {
        required_text(item.get("value")).upper()
        for item in object_list(raw.get("identifiers", [])) if item.get("type") in {"CVE", "GHSA"}
    }
    cve_id = optional_text(raw.get("cve_id"))
    if cve_id:
        aliases.add(cve_id.upper())
    aliases.discard(ghsa_id)
    refs = set(strings(raw.get("references", [])))
    advisory_url = optional_text(raw.get("html_url"))
    if advisory_url:
        refs.add(advisory_url)
    severities = raw.get("cvss_severities")
    if severities is not None and not isinstance(severities, dict):
        raise ValueError("Invalid CVSS severities")
    severities = severities or {}
    metrics = [_metric(severities.get("cvss_v3")), _metric(severities.get("cvss_v4"))]
    if metrics[0] is None:
        metrics[0] = _metric(raw.get("cvss"))
    affected = [_affected(entry) for entry in object_list(raw.get("vulnerabilities", []))]
    return {
        "source": "ghsa", "source_id": ghsa_id, "aliases": sorted(aliases),
        "affected": [entry for entry in affected if entry is not None],
        "cvss": [item for item in metrics if item is not None],
        "references": sorted(refs), "updated_at": required_text(raw.get("updated_at")),
        "withdrawn_at": optional_text(raw.get("withdrawn_at")),
    }


class GhsaAdapter:
    def __init__(self, request: JsonRequest | None = None, *, token: str | None = None):
        self._request = request if request is not None else JsonClient("ghsa")
        self._headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2026-03-10"}
        if token:
            self._headers["Authorization"] = f"Bearer {token}"

    def fetch(self, scope: SyncScope) -> SourceBatch:
        records: dict[str, SourceRecord] = {}
        ecosystem, packages = package_targets("ghsa", scope)
        for package in packages:
            query = urlencode({
                "ecosystem": GITHUB_ECOSYSTEM[ecosystem], "affects": package, "type": "reviewed", "per_page": 100,
            })
            url: str | None = f"{ADVISORIES_URL}?{query}"
            visited = set()
            while url:
                if url in visited:
                    raise invalid("ghsa", "Repeated pagination URL")
                visited.add(url)
                response, headers = self._request(url, headers=self._headers)
                try:
                    for advisory in object_list(response):
                        record = _normalize(advisory)
                        if any(
                            (item["ecosystem"], item["package"]) == (ecosystem, package)
                            for item in record["affected"]
                        ):
                            add_record("ghsa", records, record)
                    url = _next_page(headers)
                except (ValueError, TypeError) as error:
                    raise invalid("ghsa", str(error)) from error
        return snapshot("ghsa", scope, records)
