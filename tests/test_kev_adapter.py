import json
import unittest
from pathlib import Path

from vuln_aggregator.adapters.cisa_kev import CATALOG_URL, CisaKevAdapter
from vuln_aggregator.models import SourceFetchError, SyncScope, normalize_record

FIXTURE = Path(__file__).parent / "fixtures" / "kev-catalog-page.json"

SCOPE: SyncScope = {
    "scope_key": "catalog:cisa_kev", "ecosystem": "PyPI", "packages": [],
    "cve_ids": [], "since": None, "until": "2099-01-02T00:00:00Z",
}


class TestCisaKevAdapter(unittest.TestCase):
    def test_maps_a_complete_catalog_to_a_snapshot(self):
        payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
        calls = []

        def fake_request(url, *, body=None, headers=None):
            calls.append(url)
            return payload, {}

        batch = CisaKevAdapter(fake_request).fetch(SCOPE)

        self.assertEqual(calls, [CATALOG_URL])
        self.assertEqual(batch["source"], "cisa_kev")
        self.assertEqual(batch["mode"], "snapshot")
        self.assertEqual(batch["through"], payload["dateReleased"].replace("2733Z", "273300Z"))
        self.assertEqual(batch["scope_key"], "catalog:cisa_kev")
        self.assertEqual(len(batch["records"]), 2)
        for record in batch["records"]:
            normalize_record(record)
            self.assertEqual(record["aliases"], [])
            self.assertEqual(record["affected"], [])
            self.assertEqual(record["cvss"], [])
            self.assertTrue(record["updated_at"].endswith("Z"))
            self.assertEqual(record["source_id"], record["source_id"].upper())

    def test_truncated_catalog_is_rejected(self):
        payload = dict(json.loads(FIXTURE.read_text(encoding="utf-8")))
        payload["count"] = 10
        with self.assertRaises(SourceFetchError) as caught:
            CisaKevAdapter(lambda url, *, body=None, headers=None: (payload, {})).fetch(SCOPE)
        self.assertEqual(caught.exception.kind, "invalid_response")
        self.assertIn("incomplete", caught.exception.message)

    def test_date_only_added_value_becomes_an_aware_timestamp(self):
        payload = {
            "count": 1, "dateReleased": "2026-11-30T00:00:00Z",
            "vulnerabilities": [{
                "cveID": "CVE-2099-0001", "dateAdded": "2021-11-03",
            }],
        }
        batch = CisaKevAdapter(lambda url, *, body=None, headers=None: (payload, {})).fetch(SCOPE)
        self.assertEqual(batch["records"][0]["updated_at"], "2021-11-03T00:00:00Z")

    def test_missing_catalog_list_is_invalid(self):
        with self.assertRaises(SourceFetchError):
            CisaKevAdapter(lambda url, *, body=None, headers=None: ({"count": 0}, {})).fetch(SCOPE)


if __name__ == "__main__":
    unittest.main()
