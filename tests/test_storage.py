import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from support import affected, batch, record
from vuln_aggregator.storage import Repository


class StorageTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.path = Path(self.temp.name) / "vulnerabilities.sqlite3"
        self.repo = Repository(self.path)
        self.addCleanup(self.temp.cleanup)
        self.addCleanup(self.repo.close)

    def count_records(self):
        with closing(sqlite3.connect(self.path)) as connection:
            return connection.execute("SELECT COUNT(*) FROM source_records").fetchone()[0]

    def test_first_run_and_repeated_import(self):
        self.assertIsNone(self.repo.get_sync_state("osv", "demo"))
        value = batch([record()])
        self.assertEqual(self.repo.apply_batch(value), dict(inserted=1, updated=0, removed=0, unchanged=0))
        self.assertEqual(self.repo.apply_batch(value), dict(inserted=0, updated=0, removed=0, unchanged=1))
        self.assertEqual(self.count_records(), 1)
        self.assertEqual(len(self.repo.query()), 1)
        self.assertEqual(self.repo.get_sync_state("osv", "demo")["through"], value["through"])

    def test_source_updates_replace_prior_evidence_and_remerge(self):
        self.repo.apply_batch(batch([record()]))
        self.repo.apply_batch(batch([record("ghsa", "GHSA-2222-3333-4444")], source="ghsa"))
        self.assertEqual(len(self.repo.query()[0]["sources"]), 2)
        changed = record(aliases=["CVE-2099-9002"], updated_at="2099-01-02T00:00:00Z",
                         affected=[affected(fixed="2.0.0")])
        result = self.repo.apply_batch(batch([changed], day=2))
        self.assertEqual(result["updated"], 1)
        self.assertEqual(len(self.repo.query()), 2)
        [new] = [item for item in self.repo.query() if item["canonical_id"] == "CVE-2099-9002"]
        self.assertEqual(new["affected"][0]["fixed_versions"], ["2.0.0"])

    def test_older_source_revision_is_unchanged(self):
        new = record(updated_at="2099-01-02T00:00:00Z", aliases=["CVE-2099-9002"])
        self.repo.apply_batch(batch([new], day=2))
        self.assertEqual(self.repo.apply_batch(batch([record()], day=3))["unchanged"], 1)
        self.assertEqual(self.repo.query()[0]["canonical_id"], "CVE-2099-9002")

    def test_empty_incremental_keeps_records_and_advances_checkpoint(self):
        self.repo.apply_batch(batch([record()]))
        self.assertEqual(self.repo.apply_batch(batch(day=2)), dict(inserted=0, updated=0, removed=0, unchanged=0))
        self.assertEqual(len(self.repo.query()), 1)
        self.assertEqual(self.repo.get_sync_state("osv", "demo")["through"], batch(day=2)["through"])

    def test_snapshot_removes_only_orphaned_records(self):
        self.repo.apply_batch(batch([record()], mode="snapshot", scope_key="first"))
        self.repo.apply_batch(batch([record()], mode="snapshot", scope_key="second"))
        self.assertEqual(self.repo.apply_batch(batch(mode="snapshot", scope_key="first", day=2))["removed"], 0)
        self.assertEqual(len(self.repo.query()), 1)
        self.assertEqual(self.repo.apply_batch(batch(mode="snapshot", scope_key="second", day=2))["removed"], 1)
        self.assertEqual(self.count_records(), 0)
        self.assertEqual(self.repo.query(), [])

    def test_snapshot_does_not_delete_other_source(self):
        self.repo.apply_batch(batch([record()], mode="snapshot"))
        self.repo.apply_batch(batch([record("ghsa", "GHSA-2222-3333-4444")], source="ghsa"))
        self.repo.apply_batch(batch(mode="snapshot", day=2))
        self.assertEqual([entry["source"] for entry in self.repo.query()[0]["sources"]], ["ghsa"])

    def test_withdrawal_is_stored_and_reactivation_is_possible(self):
        self.repo.apply_batch(batch([record()]))
        withdrawn = record(updated_at="2099-01-02T00:00:00Z", withdrawn_at="2099-01-02T00:00:00Z")
        self.repo.apply_batch(batch([withdrawn], day=2))
        self.assertEqual(self.repo.query(), [])
        with closing(sqlite3.connect(self.path)) as connection:
            payload = json.loads(connection.execute("SELECT payload FROM source_records").fetchone()[0])
        self.assertEqual(payload["withdrawn_at"], withdrawn["withdrawn_at"])
        self.repo.apply_batch(batch([record(updated_at="2099-01-03T00:00:00Z")], day=3))
        self.assertEqual(len(self.repo.query()), 1)

    def test_filters_match_one_affected_entry_and_normalize_pypi(self):
        value = record(affected=[affected("Other", "PyPI"), affected("Demo_Package", "npm")])
        self.repo.apply_batch(batch([value]))
        self.assertEqual(self.repo.query(ecosystem="PyPI", package="Demo_Package"), [])
        self.assertEqual(len(self.repo.query(ecosystem="npm", package="Demo_Package")), 1)
        self.assertEqual(len(self.repo.query(ecosystem=" pYpI ", package=" OTHER ")), 1)
        self.assertEqual(len(self.repo.query(package="Demo_Package")), 1)

    def test_npm_ecosystem_is_case_insensitive_but_package_spelling_is_preserved(self):
        package = "@demo/core.utils"
        self.repo.apply_batch(batch([record(affected=[affected(package, "npm")])]))

        [item] = self.repo.query(ecosystem=" NPM ", package=package)
        self.assertEqual(item["affected"][0]["ecosystem"], "npm")
        self.assertEqual(item["affected"][0]["package"], package)
        self.assertEqual(self.repo.query(ecosystem="npm", package="@demo/core-utils"), [])

    def test_normalized_identity_and_query_results_are_detached(self):
        self.repo.apply_batch(batch([record(source_id=" pysec-2099-1 ", affected=[affected("Demo___Package")])]))
        self.assertEqual(self.repo.apply_batch(batch([record()]))["unchanged"], 1)
        result = self.repo.query(package="DEMO.Package")
        self.assertEqual(len(result), 1)
        result[0]["affected"][0]["ranges"].clear()
        self.assertTrue(self.repo.query()[0]["affected"][0]["ranges"])

    def test_persistence_across_connection_reopen(self):
        self.repo.apply_batch(batch([record()]))
        with Repository(self.path) as other:
            self.assertEqual(other.query(), self.repo.query())
            self.assertEqual(other.get_sync_state("osv", "demo"), self.repo.get_sync_state("osv", "demo"))

    def test_duplicate_records_are_counted_once(self):
        value = record()
        self.assertEqual(self.repo.apply_batch(batch([value, value]))["inserted"], 1)

    def test_invalid_batches_do_not_modify_data_or_state(self):
        self.repo.apply_batch(batch([record()]))
        before, state = self.repo.query(), self.repo.get_sync_state("osv", "demo")
        invalid = [
            batch([record("ghsa", "GHSA-2222-3333-4444")], day=2),
            batch([record(), record(aliases=["CVE-2099-9002"])], day=2),
            {**batch(day=2), "through": "2099-01-02T00:00:00"},
            {**batch(day=2), "mode": "other"},
            batch(source="cisa_kev", mode="incremental"),
        ]
        for value in invalid:
            with self.subTest(batch=value), self.assertRaises(ValueError):
                self.repo.apply_batch(value)
            self.assertEqual(self.repo.query(), before)
            self.assertEqual(self.repo.get_sync_state("osv", "demo"), state)

    def test_regressing_checkpoint_is_rejected(self):
        self.repo.apply_batch(batch([record()], day=2))
        before = self.repo.get_sync_state("osv", "demo")
        with self.assertRaises(ValueError):
            self.repo.apply_batch(batch(mode="snapshot", day=1))
        self.assertEqual(self.repo.get_sync_state("osv", "demo"), before)
        self.assertEqual(self.count_records(), 1)

    def test_write_failure_rolls_back_records_aggregation_and_checkpoint(self):
        self.repo.apply_batch(batch([record()]))
        before, state = self.repo.query(), self.repo.get_sync_state("osv", "demo")
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("""CREATE TRIGGER fail_checkpoint BEFORE UPDATE ON sync_state
                BEGIN SELECT RAISE(ABORT, 'simulated checkpoint write failure'); END""")
        changed = record(updated_at="2099-01-02T00:00:00Z", aliases=["CVE-2099-9002"])
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.apply_batch(batch([changed, record(source_id="PYSEC-2099-2")], mode="snapshot", day=2))
        self.assertEqual(self.repo.query(), before)
        self.assertEqual(self.repo.get_sync_state("osv", "demo"), state)
        self.assertEqual(self.count_records(), 1)
        with Repository(self.path) as reopened:
            self.assertEqual(reopened.query(), before)
        # The failed transaction released its lock; another source can still commit.
        self.repo.apply_batch(batch([record("ghsa", "GHSA-2222-3333-4444")], source="ghsa"))
        self.assertEqual(len(self.repo.query()[0]["sources"]), 2)

    def test_mid_batch_failure_rolls_back_prior_inserts(self):
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("""CREATE TRIGGER fail_second BEFORE INSERT ON source_records
                WHEN NEW.source_id = 'PYSEC-2099-2'
                BEGIN SELECT RAISE(ABORT, 'simulated row write failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.apply_batch(batch([record(), record(source_id="PYSEC-2099-2")]))
        self.assertEqual(self.count_records(), 0)
        self.assertEqual(self.repo.query(), [])
        self.assertIsNone(self.repo.get_sync_state("osv", "demo"))

    def test_failed_snapshot_rolls_back_deletion_and_membership(self):
        self.repo.apply_batch(batch([record()], mode="snapshot"))
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("""CREATE TRIGGER fail_checkpoint BEFORE UPDATE ON sync_state
                BEGIN SELECT RAISE(ABORT, 'simulated failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.apply_batch(batch(mode="snapshot", day=2))
        self.assertEqual(self.count_records(), 1)
        self.assertEqual(len(self.repo.query()), 1)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM record_scopes").fetchone()[0], 1)


    def test_kev_unknown_positive_negative_and_empty_catalog(self):
        self.repo.apply_batch(batch([record()]))
        self.assertIsNone(self.repo.query()[0]["kev"])
        kev = record("cisa_kev", "CVE-2099-9001", affected=[])
        self.repo.apply_batch(batch([kev], source="cisa_kev", mode="snapshot", day=2))
        [item] = self.repo.query()
        self.assertIs(item["kev"], True)
        self.assertEqual(len(item["sources"]), 2)
        self.assertEqual(item["kev_as_of"], batch(day=2)["through"])
        self.repo.apply_batch(batch(source="cisa_kev", mode="snapshot", day=3))
        [item] = self.repo.query()
        self.assertIs(item["kev"], False)
        self.assertEqual(item["kev_as_of"], batch(day=3)["through"])
        self.assertEqual(len(item["sources"]), 1)
        with Repository(self.path) as reopened:
            self.assertEqual(reopened.query(), [item])

    def test_empty_catalog_applies_to_future_imports(self):
        self.repo.apply_batch(batch(source="cisa_kev", mode="snapshot"))
        self.repo.apply_batch(batch([record()]))
        self.assertIs(self.repo.query()[0]["kev"], False)

    def test_no_cve_remains_unknown_after_a_complete_catalog(self):
        self.repo.apply_batch(batch([record(cve=None)]))
        self.repo.apply_batch(batch(source="cisa_kev", mode="snapshot"))
        [item] = self.repo.query()
        self.assertIsNone(item["kev"])
        self.assertIsNone(item["kev_as_of"])

    def test_latest_kev_catalog_supersedes_stale_overlapping_scope(self):
        self.repo.apply_batch(batch([record()]))
        kev = record("cisa_kev", "CVE-2099-9001", affected=[])
        self.repo.apply_batch(batch([kev], source="cisa_kev", mode="snapshot", scope_key="first", day=1))
        self.repo.apply_batch(batch(source="cisa_kev", mode="snapshot", scope_key="second", day=3))
        self.repo.apply_batch(batch([kev], source="cisa_kev", mode="snapshot", scope_key="third", day=2))
        [item] = self.repo.query()
        self.assertIs(item["kev"], False)
        self.assertEqual(item["kev_as_of"], batch(day=3)["through"])
        self.assertEqual([ref["source"] for ref in item["sources"]], ["osv"])

    def test_failed_kev_import_does_not_establish_complete_catalog(self):
        self.repo.apply_batch(batch([record()]))
        with closing(sqlite3.connect(self.path)) as connection:
            connection.execute("""CREATE TRIGGER fail_kev BEFORE INSERT ON sync_state
                WHEN NEW.source = 'cisa_kev'
                BEGIN SELECT RAISE(ABORT, 'simulated catalog failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.apply_batch(batch(source="cisa_kev", mode="snapshot"))
        self.assertIsNone(self.repo.query()[0]["kev"])
        self.assertIsNone(self.repo.get_sync_state("cisa_kev", "demo"))
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM kev_snapshot").fetchone()[0], 0)

    def test_fixtures_are_a_direct_handoff_to_c(self):
        fixtures = Path(__file__).parent / "fixtures"
        batches = json.loads((fixtures / "source-batches.json").read_text(encoding="utf-8"))
        expected = json.loads((fixtures / "expected-vulnerabilities.json").read_text(encoding="utf-8"))
        for value in batches:
            self.repo.apply_batch(value)
        self.assertEqual(self.repo.query(), expected)
        for value in batches:
            summary = self.repo.apply_batch(value)
            self.assertEqual(summary["inserted"] + summary["updated"] + summary["removed"], 0)
