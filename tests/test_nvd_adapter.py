import json
import unittest
from pathlib import Path

from vuln_aggregator.adapters.nvd import NvdAdapter
from vuln_aggregator.models import SourceFetchError, SyncScope, normalize_record

FIXTURE = Path(__file__).parent / "fixtures" / "nvd-cve-page.json"


def scope(*cve_ids):
    return {
        "scope_key": "cve-set", "ecosystem": "PyPI", "packages": [],
        "cve_ids": list(cve_ids), "since": None, "until": "2099-01-02T00:00:00Z",
    }


class TestNvdAdapter(unittest.TestCase):
    def test_maps_metrics_and_normalizes_timestamps(self):
        payload = json.loads(FIXTURE.read_text(encoding="utf-8"))
        calls = []

        def fake_request(url, *, headers=None):
            calls.append((url, headers))
            return payload, {}

        batch = NvdAdapter(fake_request).fetch(scope("cve-2024-35195"))

        self.assertEqual(batch["source"], "nvd")
        self.assertEqual(batch["mode"], "incremental")
        self.assertEqual(batch["through"], "2099-01-02T00:00:00Z")
        [record] = batch["records"]
        normalize_record(record)
        self.assertEqual(record["source_id"], "CVE-2024-35195")
        self.assertEqual(record["affected"], [])
        self.assertEqual(record["aliases"], [])
        self.assertEqual([row["version"] for row in record["cvss"]], ["3.1"])
        self.assertEqual(record["cvss"][0]["score"], 5.6)
        self.assertTrue(record["updated_at"].endswith("Z"))
        self.assertIsNone(record["withdrawn_at"])
        self.assertIn("cveId=CVE-2024-35195", calls[0][0])
        self.assertIsNone(calls[0][1])

    def test_patch_tags_must_be_explicit_and_duplicates_are_removed(self):
        patch = "https://github.com/urllib3/urllib3/pull/1800"
        related = "https://github.com/example/demo/pull/12"
        untagged = "https://github.com/example/demo/pull/13"
        malformed = "https://github.com/example/demo/pull/14"
        payload = {"vulnerabilities": [{"cve": {
            "id": "CVE-2020-26137", "lastModified": "2024-05-01T00:00:00Z",
            "references": [
                {"url": patch, "tags": ["Third Party Advisory", "Patch"]},
                {"url": patch, "tags": ["Patch"]},
                {"url": related, "tags": ["Third Party Advisory"]},
                {"url": untagged},
                {"url": malformed, "tags": "Patch"},
            ],
        }}]}
        adapter = NvdAdapter(lambda url, *, headers=None: (payload, {}))
        [record] = adapter.fetch(scope("CVE-2020-26137"))["records"]
        self.assertEqual(record["references"], sorted([patch, related, untagged, malformed]))
        self.assertEqual(record["fix_references"], [patch])

    def test_paces_requests_and_sends_the_api_key(self):
        payload = {"vulnerabilities": []}
        calls = []

        def fake_request(url, *, headers=None):
            calls.append(headers)
            return payload, {}

        sleeps = []
        NvdAdapter(fake_request, api_key="key", sleep=sleeps.append).fetch(
            scope("CVE-2099-0001", "CVE-2099-0002")
        )
        self.assertEqual(sleeps, [0.6])
        self.assertEqual(calls[0]["apiKey"], "key")

        slower = []
        NvdAdapter(fake_request, sleep=slower.append).fetch(scope("CVE-2099-0003", "CVE-2099-0004"))
        self.assertEqual(slower, [6.0])

    def test_rejected_cve_is_marked_withdrawn(self):
        payload = {"vulnerabilities": [{"cve": {
            "id": "CVE-2099-0005", "vulnStatus": "Rejected",
            "lastModified": "2024-05-01T00:00:00.000", "metrics": {}, "references": [],
        }}]}
        sleep = lambda seconds: None  # noqa: E731
        batch = NvdAdapter(lambda url, *, headers=None: (payload, {}), sleep=sleep).fetch(
            scope("CVE-2099-0005")
        )
        self.assertEqual(batch["records"][0]["withdrawn_at"], "2024-05-01T00:00:00Z")

    def test_unknown_cve_is_not_an_error(self):
        batch = NvdAdapter(lambda url, *, headers=None: ({"totalResults": 0, "vulnerabilities": []}, {})).fetch(
            scope("CVE-2099-0006")
        )
        self.assertEqual(batch["records"], [])

    def test_scope_without_cves_is_rejected(self):
        with self.assertRaises(SourceFetchError):
            NvdAdapter(lambda url, *, headers=None: ({}, {})).fetch(scope())

    def test_invalid_metric_is_reported_as_invalid_response(self):
        payload = {"vulnerabilities": [{"cve": {
            "id": "CVE-2099-0007", "lastModified": "2024-05-01T00:00:00Z",
            "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": "high"}}]},
            "references": [],
        }}]}
        with self.assertRaises(SourceFetchError) as caught:
            NvdAdapter(lambda url, *, headers=None: (payload, {})).fetch(scope("CVE-2099-0007"))
        self.assertEqual(caught.exception.kind, "invalid_response")


if __name__ == "__main__":
    unittest.main()
