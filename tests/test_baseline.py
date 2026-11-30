import json
import unittest
from pathlib import Path

from vuln_aggregator.__main__ import build_report
from vuln_aggregator.merge import aggregate
from vuln_aggregator.scoring import score

FIXTURES = Path(__file__).parent / "fixtures"


def read_fixture(filename):
    return json.loads((FIXTURES / filename).read_text(encoding="utf-8"))


class BaselineTest(unittest.TestCase):
    def setUp(self):
        self.records = read_fixture("source-records.json")

    def test_matches_full_report_contract(self):
        expected = read_fixture("expected-report.json")
        self.assertEqual(build_report(self.records, generated_at=expected["generated_at"]), expected)

    def test_same_package_does_not_merge_distinct_cves(self):
        self.records[1]["aliases"] = ["CVE-2099-9002"]
        results = aggregate(self.records)
        self.assertEqual([item["canonical_id"] for item in results], ["CVE-2099-9001", "CVE-2099-9002"])

    def test_explicit_alias_links_transitively(self):
        self.records[0]["aliases"] = [self.records[1]["source_id"]]
        [result] = aggregate(self.records)
        self.assertEqual(result["canonical_id"], "CVE-2099-9001")
        self.assertEqual(len(result["sources"]), 2)

    def test_conflicting_cves_stay_separate(self):
        self.records[0]["aliases"].append("GHSA-2222-3333-5555")
        self.records[1]["aliases"] = ["CVE-2099-9002", "GHSA-2222-3333-5555"]
        results = aggregate(self.records)
        self.assertEqual([item["canonical_id"] for item in results], ["CVE-2099-9001", "CVE-2099-9002"])
        self.assertTrue(all(item["warnings"] == ["conflicting_cve_aliases"] for item in results))
        self.assertTrue(all("GHSA-2222-3333-5555" not in item["aliases"] for item in results))

    def test_repeated_records_do_not_duplicate_sources(self):
        self.assertEqual(aggregate(self.records + self.records), aggregate(self.records))

    def test_withdrawn_record_is_excluded(self):
        self.records[0]["withdrawn_at"] = "2099-01-02T00:00:00Z"
        [result] = aggregate(self.records)
        self.assertEqual([ref["source"] for ref in result["sources"]], ["ghsa"])

    def test_known_absent_and_unknown_kev_have_distinct_scores(self):
        [result] = aggregate(self.records)
        self.assertIsNone(score(result)["priority_score"])
        self.assertEqual(score({**result, "kev": False})["priority_score"], 60.0)
        self.assertEqual(score({**result, "kev": True})["priority_score"], 80.0)
