"""CISA KEV catalog adapter: one complete snapshot per fetch.

KEV is a membership list, not an advisory feed.  A record only carries the CVE
identifier and the date it was added; the merger turns presence in the latest
complete catalog into ``kev`` true/false/unknown.  A truncated download is
rejected instead of being applied as a complete catalog.
"""

from __future__ import annotations

from ..models import SourceBatch, SourceRecord, SyncScope
from ._common import (
    JsonClient,
    JsonRequest,
    add_record,
    invalid,
    object_list,
    required_text,
    snapshot,
    utc_text,
)

CATALOG_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
)


class CisaKevAdapter:
    def __init__(self, request: JsonRequest | None = None):
        self._request = request if request is not None else JsonClient("cisa_kev", timeout=60)

    def fetch(self, scope: SyncScope) -> SourceBatch:
        payload, _ = self._request(CATALOG_URL)
        try:
            if not isinstance(payload.get("vulnerabilities"), list):
                raise ValueError("KEV catalog has no vulnerability list")
            entries = object_list(payload["vulnerabilities"])
            declared = payload.get("count")
            if isinstance(declared, int) and declared != len(entries):
                raise ValueError(f"KEV catalog is incomplete: {len(entries)} of {declared} entries")
            records: dict[str, SourceRecord] = {}
            for entry in entries:
                add_record("cisa_kev", records, _normalize(entry))
        except (ValueError, TypeError) as error:
            raise invalid("cisa_kev", str(error)) from error

        batch = snapshot("cisa_kev", scope, records)
        released = payload.get("dateReleased")
        if isinstance(released, str) and released.strip():
            # The catalog release date is the meaningful "as of" timestamp.
            batch["through"] = utc_text(released)
        return batch


def _normalize(entry: dict) -> SourceRecord:
    return {
        "source": "cisa_kev",
        "source_id": required_text(entry.get("cveID")).upper(),
        "aliases": [],
        "affected": [],
        "cvss": [],
        "references": [],
        "updated_at": utc_text(entry.get("dateAdded")),
        "withdrawn_at": None,
    }
