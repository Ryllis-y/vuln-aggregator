"""NVD 2.0 API adapter for explicit CVE lookups.

NVD is CVE centric and publishes CPE product configurations instead of package
coordinates, so it contributes identifiers, CVSS metrics and references rather
than ``affected`` entries.  The public rate limit is 5 requests / 30 s; a key
raises it to 50, which is why requests are paced here.
"""

from __future__ import annotations

import time
from typing import Any

from ..models import Cvss, SourceBatch, SourceFetchError, SourceRecord, SyncScope
from ._common import (
    JsonClient,
    JsonRequest,
    add_record,
    incremental,
    invalid,
    object_list,
    required_text,
    utc_text,
)

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
DELAY_WITHOUT_KEY = 6.0
DELAY_WITH_KEY = 0.6
METRICS = (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))


class NvdAdapter:
    def __init__(
        self,
        request: JsonRequest | None = None,
        *,
        api_key: str | None = None,
        sleep=time.sleep,
    ):
        self._request = request if request is not None else JsonClient("nvd", timeout=30)
        self._api_key = api_key
        self._sleep = sleep
        self._delay = DELAY_WITH_KEY if api_key else DELAY_WITHOUT_KEY

    def fetch(self, scope: SyncScope) -> SourceBatch:
        cves = sorted({
            value.strip().upper() for value in scope["cve_ids"]
            if isinstance(value, str) and value.strip()
        })
        if not cves:
            raise SourceFetchError("nvd", "unavailable", False, "Configure at least one CVE id")
        records: dict[str, SourceRecord] = {}
        for index, cve_id in enumerate(cves):
            if index and self._delay:
                self._sleep(self._delay)
            payload, _ = self._request(self._url(cve_id), headers=self._headers())
            try:
                for item in object_list(payload.get("vulnerabilities", [])):
                    cve = item.get("cve")
                    if not isinstance(cve, dict):
                        raise ValueError("Invalid NVD vulnerability entry")
                    add_record("nvd", records, _normalize(cve))
            except (ValueError, TypeError) as error:
                raise invalid("nvd", str(error)) from error
        return incremental("nvd", scope, records)

    def _url(self, cve_id: str) -> str:
        return f"{API_URL}?cveId={cve_id}"

    def _headers(self) -> dict[str, str] | None:
        return {"apiKey": self._api_key} if self._api_key else None


def _metric(row: dict[str, Any]) -> Cvss | None:
    data = row.get("cvssData")
    if not isinstance(data, dict):
        raise ValueError("Invalid NVD metric")
    vector = data.get("vectorString")
    score = data.get("baseScore")
    if vector is not None and not isinstance(vector, str):
        raise ValueError("Invalid NVD CVSS vector")
    if score is not None and (type(score) not in (int, float) or not 0 <= score <= 10):
        raise ValueError("Invalid NVD CVSS score")
    if not vector and score is None:
        return None
    version = data.get("version")
    return {
        "version": version if isinstance(version, str) and version else None,
        "vector": vector,
        "score": float(score) if score is not None else None,
    }


def _normalize(cve: dict[str, Any]) -> SourceRecord:
    metrics = cve.get("metrics")
    if metrics is not None and not isinstance(metrics, dict):
        raise ValueError("Invalid NVD metrics")
    metrics = metrics or {}
    cvss: list[Cvss] = []
    for key, fallback_version in METRICS:
        rows = [row for row in metrics.get(key) or [] if isinstance(row, dict)]
        if not rows:
            continue
        primary = next((row for row in rows if row.get("type") == "Primary"), rows[0])
        entry = _metric(primary)
        if entry is None:
            continue
        if entry["version"] is None:
            entry["version"] = fallback_version
        cvss.append(entry)

    references: set[str] = set()
    fixes: set[str] = set()
    for reference in object_list(cve.get("references", [])):
        url = required_text(reference.get("url"))
        references.add(url)
        tags = reference.get("tags")
        if isinstance(tags, list) and "Patch" in tags:
            fixes.add(url)
    last_modified = required_text(cve.get("lastModified"))
    rejected = cve.get("vulnStatus") == "Rejected"
    record: SourceRecord = {
        "source": "nvd",
        "source_id": required_text(cve.get("id")).upper(),
        "aliases": [],
        "affected": [],
        "cvss": cvss,
        "references": sorted(references),
        "updated_at": utc_text(last_modified),
        "withdrawn_at": utc_text(last_modified) if rejected else None,
    }
    if fixes:
        record["fix_references"] = sorted(fixes)
    return record
