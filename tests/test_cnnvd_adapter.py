import json
import unittest
from pathlib import Path

from vuln_aggregator.adapters.cnnvd import APP_ID, BASE_URL, CnnvdAdapter
from vuln_aggregator.models import SourceFetchError, SyncScope, normalize_record

FIXTURES = Path(__file__).parent / "fixtures"

SCOPE: SyncScope = {
    "scope_key": "catalog:cnnvd", "ecosystem": "PyPI", "packages": [],
    "cve_ids": [], "since": None, "until": "2099-01-02T00:00:00Z",
}


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


class TestCnnvdAdapter(unittest.TestCase):
    def _router(self, *, detail_payload=None, list_payload=None):
        calls = []

        def fake_request(url, *, body=None, headers=None):
            calls.append({"url": url, "body": body, "headers": headers})
            if url.endswith("/tourist/sign"):
                return {"code": 200, "success": True, "data": "sign-token"}, {}
            if url.endswith("/homePage/hotVulNewList"):
                return (list_payload or fixture("cnnvd-hot-page.json")), {}
            if url.endswith("/homePage/searchVulByCnnvdCode"):
                return (detail_payload or fixture("cnnvd-detail-page.json")), {}
            raise AssertionError(f"unexpected url {url}")

        return fake_request, calls

    def _adapter(self, request, **kwargs):
        return CnnvdAdapter(
            request,
            clock=lambda: "1700000000000",
            nonce=lambda: "n" * 32,
            delay=0,
            **kwargs,
        )

    def test_signs_requests_and_maps_the_detail(self):
        request, calls = self._router()
        batch = self._adapter(request, limit=1).fetch(SCOPE)

        self.assertEqual(batch["source"], "cnnvd")
        self.assertEqual(batch["mode"], "incremental")
        [record] = batch["records"]
        normalize_record(record)
        self.assertEqual(record["source_id"], "CNNVD-2026-37423931")
        self.assertEqual(record["aliases"], ["CVE-2026-123007"])
        self.assertEqual(record["affected"], [])
        self.assertEqual(record["cvss"], [])
        self.assertEqual(record["references"], ["https://my.f5.com/manage/s/article/K000163926"])
        self.assertEqual(record["fix_references"], record["references"])
        self.assertEqual(record["updated_at"], "2026-11-19T16:42:00Z")

        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[0]["url"], f"{BASE_URL}/tourist/sign")
        self.assertEqual(
            calls[0]["body"]["signStr"],
            "POST/cnnvdweb/homePage/hotVulNewList1700000000000" + "n" * 32,
        )
        self.assertEqual(calls[0]["headers"]["X-Appid"], APP_ID)
        self.assertIn("frontend/childHome", calls[0]["headers"]["Referer"])
        self.assertEqual(calls[1]["url"], f"{BASE_URL}/homePage/hotVulNewList")
        self.assertEqual(calls[1]["headers"]["X-Sign"], "sign-token")
        self.assertEqual(calls[3]["body"], {"cnnvdCode": "CNNVD-2026-37423931"})

    def test_details_are_optional(self):
        request, calls = self._router()
        batch = self._adapter(request, limit=3, details=False).fetch(SCOPE)

        self.assertEqual(len(batch["records"]), 3)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(record["aliases"] == [] for record in batch["records"]))
        self.assertTrue(all(not record.get("fix_references") for record in batch["records"]))
        self.assertEqual(
            {record["updated_at"] for record in batch["records"]},
            {"2026-11-18T00:00:00Z", "2026-11-11T00:00:00Z", "2026-11-05T00:00:00Z"},
        )

    def test_limit_caps_the_latest_list(self):
        request, _ = self._router()
        batch = self._adapter(request, limit=2, details=False).fetch(SCOPE)
        self.assertEqual(len(batch["records"]), 2)

    def test_gateway_rejection_is_classified(self):
        def request(url, *, body=None, headers=None):
            if url.endswith("/tourist/sign"):
                return {"code": 200, "data": "sign-token"}, {}
            return {"code": 4030, "message": "非法访问"}, {}

        with self.assertRaises(SourceFetchError) as caught:
            self._adapter(request, details=False).fetch(SCOPE)
        self.assertEqual(caught.exception.kind, "auth")
        self.assertFalse(caught.exception.retryable)
        self.assertIn("4030", caught.exception.message)

    def test_missing_signature_token_is_invalid(self):
        def request(url, *, body=None, headers=None):
            return {"code": 200, "data": ""}, {}

        with self.assertRaises(SourceFetchError) as caught:
            self._adapter(request).fetch(SCOPE)
        self.assertEqual(caught.exception.kind, "invalid_response")


if __name__ == "__main__":
    unittest.main()
