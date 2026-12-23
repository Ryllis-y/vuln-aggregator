import json
import unittest
from pathlib import Path
from unittest.mock import Mock

from vuln_aggregator.adapters.osv import QUERY_URL, OsvAdapter
from vuln_aggregator.models import SourceFetchError, SyncScope

SCOPE: SyncScope = {
    "scope_key": "demo-pypi", "ecosystem": "PyPI", "packages": ["Demo_Package"],
    "cve_ids": [], "since": None, "until": "2099-01-02T00:00:00Z",
}
FIXTURE = Path(__file__).parent / "fixtures" / "osv-query-page.json"


class TestOsvAdapter(unittest.TestCase):
    def test_fetches_next_page_and_preserves_range_and_alias(self):
        first = json.loads(FIXTURE.read_text(encoding="utf-8"))
        requests = []

        def fake_request(url, *, body):
            requests.append((url, body.copy()))
            return (first, {}) if len(requests) == 1 else ({}, {})

        batch = OsvAdapter(fake_request).fetch(SCOPE)
        self.assertEqual(batch["through"], SCOPE["until"])
        self.assertEqual(batch["mode"], "snapshot")
        self.assertEqual(requests[0], (QUERY_URL, {"package": {"ecosystem": "PyPI", "name": "demo-package"}}))
        self.assertEqual(requests[1][1]["page_token"], "mock-page-2")
        [record] = batch["records"]
        self.assertEqual(record["aliases"], ["CVE-2099-9001"])
        self.assertEqual(record["affected"][0]["fixed_versions"], ["1.2.0"])
        self.assertIn({"kind": "expression", "expression": "==1.0.0"}, record["affected"][0]["ranges"])
        self.assertEqual(record["cvss"][0]["version"], "3.1")
        self.assertIsNone(record["cvss"][0]["score"])

    def test_only_explicit_fix_urls_are_saved_as_fix_references(self):
        pr = "https://github.com/example/demo/pull/7"
        commit = "https://github.com/example/demo/commit/1234567"
        related = "https://github.com/example/demo/pull/8"
        fake = Mock(return_value=({"vulns": [{
            "id": "OSV-DEMO-1", "modified": SCOPE["until"],
            "references": [
                {"type": "FIX", "url": pr},
                {"type": "WEB", "url": related},
                {"type": "FIX", "url": commit},
                {"type": "FIX", "url": pr},
            ],
        }]}, {}))
        [record] = OsvAdapter(fake).fetch(SCOPE)["records"]
        self.assertEqual(record["references"], [commit, pr, related])
        self.assertEqual(record["fix_references"], [commit, pr])

    def test_repeated_token_invalidates_batch(self):
        fake = Mock(return_value=({"next_page_token": "duplicate"}, {}))
        with self.assertRaises(SourceFetchError) as raised:
            OsvAdapter(fake).fetch(SCOPE)
        self.assertEqual(raised.exception.kind, "invalid_response")
        self.assertEqual(fake.call_count, 2)

    def test_page_failure_is_reported_instead_of_returning_partial_data(self):
        first = json.loads(FIXTURE.read_text(encoding="utf-8"))
        fake = Mock(side_effect=[(first, {}), SourceFetchError("osv", "timeout", True, "timeout")])
        with self.assertRaises(SourceFetchError) as raised:
            OsvAdapter(fake).fetch(SCOPE)
        self.assertTrue(raised.exception.retryable)

    def test_unsupported_scope_fails_before_request(self):
        fake = Mock()
        with self.assertRaises(SourceFetchError):
            OsvAdapter(fake).fetch({**SCOPE, "ecosystem": "Go"})
        fake.assert_not_called()

    def test_npm_scope_preserves_scoped_package_name_and_semver_events(self):
        package = "@demo/core.utils"
        fake = Mock(return_value=({"vulns": [{
            "id": "OSV-DEMO-NPM",
            "modified": SCOPE["until"],
            "affected": [{
                "package": {"ecosystem": "npm", "name": package},
                "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}],
            }],
        }]}, {}))

        batch = OsvAdapter(fake).fetch({**SCOPE, "ecosystem": "npm", "packages": [package, f" {package} "]})

        fake.assert_called_once_with(QUERY_URL, body={"package": {"ecosystem": "npm", "name": package}})
        [record] = batch["records"]
        self.assertFalse(record.get("fix_references"))
        [affected] = record["affected"]
        self.assertEqual(affected["ecosystem"], "npm")
        self.assertEqual(affected["package"], package)
        self.assertEqual(affected["ranges"], [{"kind": "events", "events": [{"introduced": "0"}, {"fixed": "1.2.0"}]}])
        self.assertEqual(affected["fixed_versions"], ["1.2.0"])
