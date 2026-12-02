"""Scoring tests (member C): published scores, vectors and KEV states."""

import unittest

from vuln_aggregator.scoring import base_score, score


def metric(source="ghsa", vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
           value=7.5, version="3.1", source_id="X"):
    return {"version": version, "vector": vector, "score": value, "source": source, "source_id": source_id}


def vuln(cvss=(), kev=False):
    return {
        "canonical_id": "CVE-2099-9001", "aliases": [], "sources": [], "affected": [],
        "cvss": list(cvss), "references": [], "kev": kev, "kev_as_of": None, "warnings": [],
    }


class BaseScoreTest(unittest.TestCase):
    def test_known_vectors(self):
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), 7.5)
        self.assertEqual(base_score("CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"), 7.5)

    def test_unscorable_vectors(self):
        self.assertIsNone(base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"))
        self.assertIsNone(base_score("AV:N/AC:L/Au:N/C:P/I:P/A:P"))
        self.assertIsNone(base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H"))
        self.assertIsNone(base_score(None))


class ScoreTest(unittest.TestCase):
    def test_published_score_and_kev(self):
        result = score(vuln([metric()], kev=True))
        self.assertEqual(result["priority_score"], 80.0)
        self.assertEqual(result["status"], "scored")
        self.assertEqual(result["cvss_source"], "ghsa")
        self.assertEqual(result["kev"], True)

    def test_vector_only_record_is_scored_from_the_vector(self):
        # OSV ships CVSS_V3 as a vector without a number.
        result = score(vuln([metric(source="osv", value=None)]))
        self.assertEqual(result["cvss_score"], 7.5)
        self.assertEqual(result["priority_score"], 60.0)
        self.assertEqual(result["cvss_source"], "osv")

    def test_missing_kev_state_keeps_the_item_unscored(self):
        result = score(vuln([metric()], kev=None))
        self.assertIsNone(result["priority_score"])
        self.assertEqual(result["status"], "needs_review")

    def test_cvss_v4_only_is_needs_review(self):
        vector = "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"
        result = score(vuln([metric(vector=vector, value=None, version="4.0")]))
        self.assertIsNone(result["priority_score"])
        self.assertEqual(result["status"], "needs_review")
        self.assertIsNone(result["cvss_source"])

    def test_source_priority_beats_higher_score(self):
        result = score(vuln([
            metric(source="ghsa", value=9.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            metric(source="nvd", value=6.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N"),
        ]))
        self.assertEqual(result["cvss_source"], "nvd")
        self.assertEqual(result["priority_score"], 48.0)

    def test_same_source_uses_the_higher_score(self):
        result = score(vuln([
            metric(source="osv", value=6.0, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N"),
            metric(source="osv", value=9.8, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        ]))
        self.assertEqual(result["cvss_score"], 9.8)
        self.assertEqual(result["priority_score"], 78.4)

    def test_cvss_30_is_only_a_fallback(self):
        result = score(vuln([metric(
            version="3.0", value=9.8, vector="CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        )]))
        self.assertEqual(result["status"], "scored")
        self.assertEqual(result["cvss_version"], "3.0")
        self.assertEqual(result["priority_score"], 78.4)

    def test_cvss_31_wins_over_a_higher_30_score(self):
        result = score(vuln([
            metric(version="3.0", value=9.8, vector="CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            metric(version="3.1", value=5.0, vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N"),
        ]))
        self.assertEqual(result["cvss_version"], "3.1")
        self.assertEqual(result["cvss_score"], 5.0)

    def test_kev_unknown_sources_are_ignored(self):
        # CISA KEV never contributes a CVSS row; a row without a known source
        # cannot be selected.
        result = score(vuln([metric(source="cisa_kev", value=9.8)]))
        self.assertEqual(result["status"], "needs_review")


if __name__ == "__main__":
    unittest.main()
