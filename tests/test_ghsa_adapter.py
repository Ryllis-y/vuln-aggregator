import json
import unittest
from pathlib import Path
from unittest.mock import Mock
from urllib.parse import parse_qs, urlsplit

from vuln_aggregator.adapters.ghsa import GhsaAdapter
from vuln_aggregator.adapters.osv import OsvAdapter
from vuln_aggregator.merge import aggregate
from vuln_aggregator.models import SourceFetchError, SyncScope

SCOPE: SyncScope = {
    "scope_key": "demo-pypi", "ecosystem": "PyPI", "packages": ["Demo.Package"],
    "cve_ids": [], "since": None, "until": "2099-01-02T00:00:00Z",
}
FIXTURES = Path(__file__).parent / "fixtures"


class TestGhsaAdapter(unittest.TestCase):
    def setUp(self):
        self.page = json.loads((FIXTURES / "ghsa-advisories-page.json").read_text(encoding="utf-8"))

    def test_uses_pypi_filter_and_follows_next_link(self):
        next_url = "https://api.github.com/advisories?after=mock"
        response_headers = {"link": f'<https://api.github.com/advisories?before=abc>; rel="prev", <{next_url}>; rel="next"'}
        fetch = Mock(side_effect=[(self.page, response_headers), ([], {})])
        batch = GhsaAdapter(fetch).fetch(SCOPE)
        first_url = fetch.call_args_list[0].args[0]
        self.assertEqual(parse_qs(urlsplit(first_url).query)["ecosystem"], ["pip"])
        self.assertEqual(parse_qs(urlsplit(first_url).query)["affects"], ["demo-package"])
        self.assertEqual(fetch.call_args_list[1].args[0], next_url)
        self.assertEqual(batch["mode"], "snapshot")
        [record] = batch["records"]
        self.assertEqual(record["aliases"], ["CVE-2099-9001"])
        self.assertEqual(record["affected"][0]["fixed_versions"], ["1.2.0"])
        self.assertEqual([metric["score"] for metric in record["cvss"]], [7.5])

    def test_rejects_next_page_outside_github_endpoint(self):
        fetch = Mock(return_value=(self.page, {"Link": '<https://example.com/advisories?after=mock>; rel="next"'}))
        with self.assertRaises(SourceFetchError) as raised:
            GhsaAdapter(fetch, token="fixture-token").fetch(SCOPE)
        self.assertEqual(raised.exception.kind, "invalid_response")
        fetch.assert_called_once()

    def test_npm_query_uses_scoped_name_and_keeps_fix_evidence(self):
        package = "@demo/core.utils"
        self.page[0]["vulnerabilities"] = [{
            "package": {"ecosystem": "npm", "name": package},
            "vulnerable_version_range": "< 1.2.0",
            "first_patched_version": "1.2.0",
        }]
        fake = Mock(return_value=(self.page, {}))

        batch = GhsaAdapter(fake).fetch({**SCOPE, "ecosystem": "npm", "packages": [package]})

        query = parse_qs(urlsplit(fake.call_args.args[0]).query)
        self.assertEqual(query["ecosystem"], ["npm"])
        self.assertEqual(query["affects"], [package])
        [record] = batch["records"]
        [affected] = record["affected"]
        self.assertEqual(affected, {
            "ecosystem": "npm", "package": package,
            "ranges": [{"kind": "expression", "expression": "< 1.2.0"}],
            "fixed_versions": ["1.2.0"],
        })

    def test_npm_scope_drops_a_same_named_pypi_only_advisory(self):
        fake = Mock(return_value=(self.page, {}))

        batch = GhsaAdapter(fake).fetch({**SCOPE, "ecosystem": "npm", "packages": ["demo-package"]})

        self.assertEqual(batch["records"], [])

    def test_ghsa_and_osv_output_can_merge_without_adapting_the_schema(self):
        osv_page = json.loads((FIXTURES / "osv-query-page.json").read_text(encoding="utf-8"))
        osv = OsvAdapter(Mock(side_effect=[(osv_page, {}), ({}, {})])).fetch(SCOPE)
        ghsa = GhsaAdapter(Mock(return_value=(self.page, {}))).fetch(SCOPE)
        [result] = aggregate(osv["records"] + ghsa["records"])
        self.assertEqual(result["canonical_id"], "CVE-2099-9001")
        self.assertEqual({source["source"] for source in result["sources"]}, {"osv", "ghsa"})
