"""Final B acceptance: evidence, incremental equivalence and crash recovery."""

import json
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from support import affected, batch, record
from vuln_aggregator.backup_db import backup_database
from vuln_aggregator.merge import aggregate
from vuln_aggregator.storage import Repository, SCHEMA_VERSION


class BAcceptanceTest(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "live.sqlite3"
        self.repo = Repository(self.path)
        self.addCleanup(self.repo.close)

    def rows(self, table):
        with closing(sqlite3.connect(self.path)) as connection:
            return connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]

    def assert_full_equivalence(self):
        with closing(sqlite3.connect(self.path)) as connection:
            records = [json.loads(row[0]) for row in connection.execute("SELECT payload FROM source_records")]
            row = connection.execute("SELECT payload FROM kev_snapshot").fetchone()
        self.assertEqual(self.repo.query(), aggregate(records, kev_snapshot=json.loads(row[0]) if row else None))

    def test_real_advisory_evidence_same_source_different_ids(self):
        records = json.loads((Path(__file__).parent / "fixtures/b-real-source-records.json").read_text(encoding="utf-8"))
        osv = [item for item in records if item["source"] == "osv"]
        ghsa = [item for item in records if item["source"] == "ghsa"]
        # Separate synthetic control; same package name must not imply identity.
        control = record(source_id="PYSEC-2099-9", cve="CVE-2099-9999",
                         affected=[affected("requests", fixed="99.0")])
        inputs = batch(osv + [control])
        self.repo.apply_batch(inputs)
        self.repo.apply_batch(batch(ghsa, source="ghsa"))
        self.assertEqual(self.rows("source_records"), 4)
        self.assertEqual(self.repo.apply_batch(inputs)["unchanged"], 3)
        self.assertEqual(self.repo.apply_batch(batch(ghsa, source="ghsa"))["unchanged"], 1)
        self.assertEqual(self.rows("source_records"), 4)
        actual = self.repo.query("PyPI", "requests")
        self.assertEqual(len(actual), 2)
        item = actual[0]
        self.assertEqual(item["canonical_id"], "CVE-2024-35195")
        expected = {("osv", "GHSA-9WX4-H78V-VM56"), ("osv", "PYSEC-2026-1873"),
                    ("ghsa", "GHSA-9WX4-H78V-VM56")}
        self.assertEqual({(r["source"], r["source_id"]) for r in item["sources"]}, expected)
        self.assertEqual({(r["source"], r["source_id"]) for r in item["affected"]}, expected)
        self.assertEqual([r["fixed_versions"] for r in item["affected"]], [["2.32.0"]] * 3)
        self.assertEqual(len(item["references"]), 3)
        self.assert_full_equivalence()

    def test_write_failure_preserves_state_then_same_batch_retries(self):
        self.repo.apply_batch(batch([record()], mode="snapshot"))
        self.repo.apply_batch(batch([record("ghsa", "GHSA-2222-3333-4444")], source="ghsa"))
        before = self.repo.query()
        checkpoint = self.repo.get_sync_state("osv", "demo")
        other_checkpoint = self.repo.get_sync_state("ghsa", "demo")
        tables = ["source_records", "record_scopes", "vulnerabilities", "aggregation_inputs",
                  "aggregation_identifiers", "aggregation_members"]
        counts = {table: self.rows(table) for table in tables}
        # Abort at the checkpoint after source and derived writes have run.
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("""CREATE TRIGGER fail_checkpoint BEFORE UPDATE ON sync_state
                WHEN NEW.source = 'osv'
                BEGIN SELECT RAISE(ABORT, 'simulated checkpoint write failure'); END""")
        changed = batch([record(affected=[affected(fixed="2.0.0")],
                                updated_at="2099-01-02T00:00:00Z"),
                         record(source_id="PYSEC-2099-2", cve="CVE-2099-9002")],
                        mode="snapshot", day=2)
        with self.assertRaises(sqlite3.IntegrityError):
            self.repo.apply_batch(changed)
        with Repository(self.path) as reopened:
            self.assertEqual(reopened.query(), before)
            self.assertEqual(reopened.get_sync_state("osv", "demo"), checkpoint)
        self.assertEqual({table: self.rows(table) for table in tables}, counts)
        self.assertEqual(self.repo.get_sync_state("ghsa", "demo"), other_checkpoint)
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.execute("DROP TRIGGER fail_checkpoint")
        self.assertEqual(self.repo.apply_batch(changed),
                         dict(inserted=1, updated=1, removed=0, unchanged=0))
        self.assertEqual(self.repo.get_sync_state("osv", "demo")["through"], changed["through"])
        self.assertEqual(self.repo.get_sync_state("ghsa", "demo"), other_checkpoint)
        self.assertEqual(self.rows("source_records"), 3)
        self.assertEqual(len(self.repo.query()), 2)
        self.assertEqual(self.repo.apply_batch(changed)["unchanged"], 2)
        self.assertEqual(self.rows("source_records"), 3)
        self.assert_full_equivalence()

    def test_alias_bridge_join_split_conflict_and_withdrawal(self):
        a = record(source_id="OSV-A", cve="CVE-2099-1001")
        b = record(source_id="OSV-B", cve="CVE-2099-1002")
        isolated = record(source_id="OSV-C", cve="CVE-2099-1003")
        bridge = record("ghsa", "BRIDGE", cve=None, aliases=["OSV-A", "OSV-B"])
        self.repo.apply_batch(batch([a, b, isolated], mode="snapshot"))
        with patch.object(self.repo, "_rebuild", side_effect=AssertionError("unexpected full rebuild")):
            self.repo.apply_batch(batch([bridge], source="ghsa", mode="snapshot"))
            self.assert_full_equivalence()
            self.assertTrue(any("conflicting_cve_aliases" in item["warnings"] for item in self.repo.query()))
            self.repo.apply_batch(batch([dict(bridge, withdrawn_at="2099-01-02T00:00:00Z",
                                              updated_at="2099-01-02T00:00:00Z")],
                                        source="ghsa", mode="snapshot", day=2))
            self.assert_full_equivalence()
            self.repo.apply_batch(batch(mode="snapshot", source="ghsa", day=3))
            self.assert_full_equivalence()
            self.assertEqual(len(self.repo.query()), 3)
            self.assertFalse(any("conflicting_cve_aliases" in item["warnings"] for item in self.repo.query()))

    def test_only_touched_components_are_recomputed(self):
        records = [record(source_id=f"OSV-{i}", cve=f"CVE-2099-{1000+i}") for i in range(50)]
        self.repo.apply_batch(batch(records))
        revised = dict(records[0], updated_at="2099-01-02T00:00:00Z", affected=[affected(fixed="2.0")])
        with patch("vuln_aggregator.storage.aggregate", wraps=aggregate) as fn:
            self.repo.apply_batch(batch([revised], day=2))
            self.assertEqual(fn.call_count, 1)
            self.assertEqual(len(fn.call_args.args[0]), 1)
            self.repo.apply_batch(batch([revised], day=2))
            self.assertEqual(fn.call_count, 1)
        self.assert_full_equivalence()

    def test_kev_refresh_and_non_kev_increment_preserve_global_state(self):
        listed = record("cisa_kev", "CVE-2099-1001", cve=None, affected=[])
        self.repo.apply_batch(batch([listed], source="cisa_kev", mode="snapshot"))
        self.repo.apply_batch(batch([record(cve="CVE-2099-1001"),
                                    record(source_id="OSV-B", cve="CVE-2099-1002")]))
        self.assert_full_equivalence()
        self.assertEqual([item["kev"] for item in self.repo.query()], [True, False])
        self.repo.apply_batch(batch([], source="cisa_kev", mode="snapshot", day=2))
        self.assert_full_equivalence()
        self.assertEqual([item["kev"] for item in self.repo.query()], [False, False])
        self.assertTrue(all(item["kev_as_of"] == "2099-01-02T00:00:00Z" for item in self.repo.query()))

    def test_legacy_migration_and_backup_keep_data_and_checkpoints(self):
        self.repo.apply_batch(batch([record()]))
        before, checkpoint = self.repo.query(), self.repo.get_sync_state("osv", "demo")
        self.repo.close()
        with closing(sqlite3.connect(self.path)) as connection, connection:
            connection.executescript("""
                DROP TABLE aggregation_members;
                DROP TABLE aggregation_identifiers;
                DROP TABLE aggregation_inputs;
                PRAGMA user_version = 0;
            """)
        destination = Path(self.temp.name) / "before-migration.sqlite3"
        backup_database(self.path, destination)
        self.repo = Repository(self.path)
        self.addCleanup(self.repo.close)
        self.assertEqual(self.repo.query(), before)
        self.assertEqual(self.repo.get_sync_state("osv", "demo"), checkpoint)
        with closing(sqlite3.connect(self.path)) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        with closing(sqlite3.connect(destination)) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 0)
        with Repository(destination) as restored:
            self.assertEqual(restored.query(), before)
            self.assertEqual(restored.get_sync_state("osv", "demo"), checkpoint)
        with self.assertRaises(FileExistsError):
            backup_database(self.path, destination)
        with self.assertRaises(ValueError):
            backup_database(self.path, self.path)
        self.repo.apply_batch(batch([record(source_id="OSV-OTHER", cve="CVE-2099-9002")], day=2))
        self.assert_full_equivalence()
        with Repository(destination) as restored:
            self.assertEqual(restored.query(), before)

    def test_future_schema_is_rejected(self):
        path = Path(self.temp.name) / "future.sqlite3"
        with closing(sqlite3.connect(path)) as connection, connection:
            connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
        with self.assertRaises(ValueError):
            Repository(path)
        with closing(sqlite3.connect(path)) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION + 1)


if __name__ == "__main__":
    unittest.main()
