"""Sync orchestration tests (member C): order, isolation, checkpoints."""

import unittest

from support import record
from vuln_aggregator.models import SourceFetchError
from vuln_aggregator.storage import Repository
from vuln_aggregator.sync import ALL_SOURCES, collect_cves, run_sync


class FakeAdapter:
    def __init__(self, source, *, records=(), error=None, mode="incremental"):
        self.source = source
        self._records = list(records)
        self._error = error
        self._mode = mode
        self.scopes = []

    def fetch(self, scope):
        self.scopes.append(scope)
        if self._error is not None:
            raise self._error
        return {
            "source": self.source,
            "scope_key": scope["scope_key"],
            "mode": self._mode,
            "through": scope["until"],
            "records": list(self._records),
        }


def adapters(**overrides):
    built = {
        "osv": FakeAdapter("osv"),
        "ghsa": FakeAdapter("ghsa"),
        "cnnvd": FakeAdapter("cnnvd", mode="snapshot"),
        "cisa_kev": FakeAdapter("cisa_kev", mode="snapshot"),
        "nvd": FakeAdapter("nvd"),
    }
    built.update(overrides)
    return built


class SyncTest(unittest.TestCase):
    def setUp(self):
        self.repository = Repository(":memory:")
        self.addCleanup(self.repository.close)

    def test_package_sources_run_first_and_nvd_sees_their_cves(self):
        osv = FakeAdapter("osv", records=[record("osv", "PYSEC-1", "CVE-2099-9001")])
        ghsa = FakeAdapter("ghsa", records=[record("ghsa", "GHSA-2222-3333-4444", "CVE-2099-9001")])
        nvd = FakeAdapter("nvd", records=[record("nvd", "CVE-2099-9001")])
        result = run_sync(
            self.repository,
            adapters=adapters(osv=osv, ghsa=ghsa, nvd=nvd),
            packages=["demo-package"],
        )

        self.assertEqual([outcome.source for outcome in result.outcomes], list(ALL_SOURCES))
        self.assertTrue(all(outcome.status == "ok" for outcome in result.outcomes), result.outcomes)
        self.assertEqual(result.exit_code(), 0)
        self.assertEqual(osv.scopes[0]["scope_key"], "pkg:PyPI:demo-package")
        self.assertEqual(nvd.scopes[0]["cve_ids"], ["CVE-2099-9001"])
        self.assertEqual(nvd.scopes[0]["scope_key"], "cve-set")
        self.assertEqual(osv.scopes[0]["until"], nvd.scopes[0]["until"])

        [item] = [entry for entry in self.repository.query() if entry["canonical_id"] == "CVE-2099-9001"]
        self.assertEqual({ref["source"] for ref in item["sources"]}, {"osv", "ghsa", "nvd"})

    def test_failure_is_isolated_and_keeps_other_batches(self):
        failure = SourceFetchError("osv", "rate_limited", True, "HTTP 429")
        ghsa = FakeAdapter("ghsa", records=[record("ghsa", "GHSA-2222-3333-4444", "CVE-2099-9001")])
        result = run_sync(
            self.repository,
            adapters=adapters(osv=FakeAdapter("osv", error=failure), ghsa=ghsa),
            packages=["demo-package"],
            sources=("osv", "ghsa"),
        )

        self.assertEqual(result.exit_code(), 1)
        failed = next(outcome for outcome in result.outcomes if outcome.source == "osv")
        self.assertEqual(failed.error["kind"], "rate_limited")
        self.assertTrue(failed.error["retryable"])
        self.assertEqual(len(self.repository.query()), 1)

    def test_catalog_sources_ignore_the_package_filter(self):
        kev = FakeAdapter("cisa_kev", records=[], mode="snapshot")
        cnnvd = FakeAdapter("cnnvd", records=[record("cnnvd", "CNNVD-2099-1", "CVE-2099-9002")], mode="snapshot")
        result = run_sync(
            self.repository,
            adapters=adapters(cisa_kev=kev, cnnvd=cnnvd),
            packages=[],
            sources=("cnnvd", "cisa_kev"),
        )

        self.assertEqual(result.exit_code(), 0)
        self.assertEqual(cnnvd.scopes[0]["scope_key"], "catalog:cnnvd")
        self.assertEqual(kev.scopes[0]["scope_key"], "catalog:cisa_kev")
        self.assertEqual(len(self.repository.query()), 1)

    def test_package_and_nvd_sources_skip_without_scope(self):
        result = run_sync(
            self.repository,
            adapters=adapters(),
            packages=[],
            sources=("osv", "ghsa", "nvd", "cisa_kev"),
        )
        statuses = {outcome.source: outcome.status for outcome in result.outcomes}
        self.assertEqual(statuses["osv"], "skipped")
        self.assertEqual(statuses["ghsa"], "skipped")
        self.assertEqual(statuses["nvd"], "skipped")
        self.assertEqual(statuses["cisa_kev"], "ok")
        self.assertEqual(result.exit_code(), 0)

    def test_unimplemented_adapter_is_reported_as_unavailable(self):
        present = {key: value for key, value in adapters().items() if key != "cnnvd"}
        result = run_sync(
            self.repository,
            adapters=present,
            unavailable={"cnnvd": "adapter module not available: No module named ..."},
            packages=[],
            sources=("cnnvd",),
        )
        [outcome] = result.outcomes
        self.assertEqual(outcome.status, "unavailable")
        self.assertEqual(outcome.error["kind"], "unavailable")
        self.assertEqual(result.exit_code(), 1)

    def test_total_failure_still_returns_one(self):
        failure = SourceFetchError("osv", "auth", False, "denied")
        result = run_sync(
            self.repository,
            adapters=adapters(
                osv=FakeAdapter("osv", error=failure),
                ghsa=FakeAdapter("ghsa", error=failure),
            ),
            packages=["demo-package"],
            sources=("osv", "ghsa"),
        )
        self.assertEqual(result.counts["ok"], 0)
        self.assertEqual(result.exit_code(), 1)

    def test_unknown_source_is_rejected(self):
        with self.assertRaises(ValueError):
            run_sync(self.repository, adapters=adapters(), sources=("nope",))

    def test_explicit_cve_ids_are_merged_with_discovered_ones(self):
        nvd = FakeAdapter("nvd")
        osv = FakeAdapter("osv", records=[record("osv", "PYSEC-1", "CVE-2099-9001")])
        run_sync(
            self.repository,
            adapters=adapters(osv=osv, nvd=nvd),
            packages=["demo-package"],
            sources=("osv", "nvd"),
            cve_ids=["cve-2099-9002"],
        )
        self.assertEqual(nvd.scopes[0]["cve_ids"], ["CVE-2099-9001", "CVE-2099-9002"])

    def test_collect_cves_deduplicates_and_prefers_package_evidence(self):
        for source, seeded in (
            ("osv", [record("osv", "PYSEC-1", "CVE-2099-9001")]),
            ("ghsa", [record("ghsa", "GHSA-2222-3333-4444", "CVE-2099-9002")]),
            ("cisa_kev", [record("cisa_kev", "CVE-2001-0001", None, affected=[])]),
        ):
            self.repository.apply_batch({
                "source": source, "scope_key": "seed", "mode": "incremental" if source != "cisa_kev" else "snapshot",
                "through": "2099-01-01T00:00:00Z", "records": seeded,
            })
        # KEV-only ids sort first alphabetically but must not eat the NVD budget.
        self.assertEqual(
            collect_cves(self.repository),
            ["CVE-2099-9001", "CVE-2099-9002", "CVE-2001-0001"],
        )
        self.assertEqual(collect_cves(self.repository, 1), ["CVE-2099-9001"])


if __name__ == "__main__":
    unittest.main()
