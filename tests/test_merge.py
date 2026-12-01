import itertools
import unittest
from copy import deepcopy

from support import affected, batch, record
from vuln_aggregator.merge import aggregate
from vuln_aggregator.models import normalize_record, utc_timestamp


class MergeTest(unittest.TestCase):
    def test_same_cve_keeps_all_sources_and_packages(self):
        records = [record(), record("ghsa", "GHSA-2222-3333-4444", affected=[affected("other")])]
        [item] = aggregate(records)
        self.assertEqual(len(item["sources"]), 2)
        self.assertEqual({entry["package"] for entry in item["affected"]}, {"demo-package", "other"})

    def test_shared_package_without_alias_is_not_an_identity(self):
        self.assertEqual(len(aggregate([record(cve=None), record("ghsa", "GHSA-2222-3333-4444", cve=None)])), 2)

    def test_alias_only_chain_has_stable_internal_id(self):
        a = record(cve=None, aliases=["GHSA-2222-3333-4444"])
        b = record("ghsa", "GHSA-2222-3333-4444", cve=None)
        first = aggregate([a, b])
        self.assertEqual(first, aggregate([b, a]))
        self.assertEqual(first[0]["canonical_id"], "ghsa:GHSA-2222-3333-4444")

    def test_transitive_conflict_does_not_assign_ambiguous_record(self):
        a = record(aliases=["CVE-2099-9001", "SHARED"])
        b = record("ghsa", "GHSA-2222-3333-4444", aliases=["CVE-2099-9002", "SHARED"])
        unassigned = record("cnnvd", "CNNVD-209901-1", cve=None, aliases=["SHARED"])
        for values in itertools.permutations([a, b, unassigned]):
            items = aggregate(values)
            self.assertEqual(len(items), 3)
            self.assertTrue(all("conflicting_cve_aliases" in item["warnings"] for item in items))
            self.assertTrue(all("SHARED" not in item["aliases"] for item in items))
            self.assertEqual(len({item["canonical_id"] for item in items}), 3)

    def test_single_record_with_multiple_cves_is_not_assigned_arbitrarily(self):
        [item] = aggregate([record(aliases=["CVE-2099-9001", "CVE-2099-9002"])])
        self.assertEqual(item["canonical_id"], "osv:PYSEC-2099-1")
        self.assertEqual(item["aliases"], ["PYSEC-2099-1"])
        self.assertIn("conflicting_cve_aliases", item["warnings"])

    def test_fixed_version_and_cvss_conflicts_keep_both_evidence_items(self):
        a = record(cvss=[{"version": "3.1", "vector": "vector-a", "score": 5.0}])
        b = record("ghsa", "GHSA-2222-3333-4444", affected=[affected(fixed="2.0.0")],
                   cvss=[{"version": "3.1", "vector": "vector-b", "score": 9.0}])
        [item] = aggregate([a, b])
        self.assertEqual(item["warnings"], [
            "conflicting_cvss_scores", "conflicting_cvss_vectors",
            "conflicting_fixed_versions", "differing_version_ranges",
        ])
        self.assertEqual(len(item["affected"]), 2)
        self.assertEqual(len(item["cvss"]), 2)

    def test_latest_revision_is_used_regardless_of_order(self):
        old = record()
        new = record(aliases=["CVE-2099-9002"], updated_at="2099-01-02T00:00:00Z")
        for values in ([new, old], [old, new]):
            self.assertEqual(aggregate(values)[0]["canonical_id"], "CVE-2099-9002")

    def test_withdrawn_revision_cannot_be_resurrected_by_old_data(self):
        withdrawn = record(withdrawn_at="2099-01-02T00:00:00Z", updated_at="2099-01-02T00:00:00Z")
        self.assertEqual(aggregate([withdrawn, record()]), [])

    def test_withdrawn_alias_bridge_does_not_join_active_records(self):
        a = record(cve=None)
        b = record("ghsa", "GHSA-2222-3333-4444", cve=None)
        bridge = record("cnnvd", "CNNVD-209901-1", aliases=[a["source_id"], b["source_id"]],
                        withdrawn_at="2099-01-02T00:00:00Z")
        self.assertEqual(len(aggregate([a, b, bridge])), 2)

    def test_normalization_preserves_range_semantics_and_input(self):
        original = record(source_id=" pysec-2099-1 ", aliases=[" cve-2099-9001 "],
                          affected=[affected("Demo...Package", "pypi")])
        saved = deepcopy(original)
        [item] = aggregate([original])
        self.assertEqual(item["canonical_id"], "CVE-2099-9001")
        self.assertEqual(item["affected"][0]["package"], "demo-package")
        self.assertEqual(item["affected"][0]["ranges"], original["affected"][0]["ranges"])
        self.assertEqual(original, saved)
        item["affected"][0]["ranges"].clear()
        self.assertEqual(original, saved)

    def test_kev_needs_a_complete_snapshot_and_a_confirmed_cve(self):
        kev = record("cisa_kev", "CVE-2099-9001", affected=[])
        self.assertIsNone(aggregate([record(), kev])[0]["kev"])
        snapshot = batch([kev], source="cisa_kev", mode="snapshot", day=2)
        [item] = aggregate([record()], kev_snapshot=snapshot)
        self.assertIs(item["kev"], True)
        self.assertEqual(item["kev_as_of"], snapshot["through"])
        [unknown] = aggregate([record(cve=None)], kev_snapshot=batch(source="cisa_kev", mode="snapshot"))
        self.assertIsNone(unknown["kev"])
        self.assertIsNone(unknown["kev_as_of"])

    def test_ambiguous_catalog_entry_cannot_prove_absence(self):
        kev = record("cisa_kev", "KEV-AMBIGUOUS", aliases=["CVE-2099-9001", "CVE-2099-9002"], affected=[])
        items = aggregate([record()], kev_snapshot=batch([kev], source="cisa_kev", mode="snapshot"))
        item = next(item for item in items if item["canonical_id"] == "CVE-2099-9001")
        self.assertIsNone(item["kev"])

    def test_timezone_offsets_and_fractional_seconds(self):
        self.assertEqual(utc_timestamp("2099-01-01T08:00:00+08:00"), "2099-01-01T00:00:00Z")
        older = record(updated_at="2099-01-01T00:00:00Z")
        newer = record(updated_at="2099-01-01T00:00:00.1Z", aliases=["CVE-2099-9002"])
        self.assertEqual(aggregate([newer, older])[0]["canonical_id"], "CVE-2099-9002")
        with self.assertRaises(ValueError):
            utc_timestamp("2099-01-01T00:00:00")

    def test_invalid_cvss_and_ranges_are_rejected(self):
        for number in (float("nan"), float("inf"), 10.1, -1, True):
            with self.subTest(number=number), self.assertRaises(ValueError):
                normalize_record(record(cvss=[{"version": "3.1", "vector": None, "score": number}]))
        value = record()
        value["affected"][0]["ranges"] = [{"kind": "unknown"}]
        with self.assertRaises(ValueError):
            normalize_record(value)
