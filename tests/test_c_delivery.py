"""Offline C delivery regression tests."""
import contextlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vuln_aggregator.cli import main
from vuln_aggregator.scoring import score
from vuln_aggregator.models import SourceFetchError
from test_cli import FakeAdapter

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from verify_c import run, FIRST

class DeliveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_daily_fixture_and_failure_recovery(self):
        with contextlib.redirect_stdout(io.StringIO()):
            log, report = run(self.root / "fixture")
        self.assertTrue(log.exists() and report.exists())

    def test_sync_log_redacts_secrets_and_records_failure(self):
        log = self.root / "runs.jsonl"
        args = ["sync", "--db", str(self.root / "db.sqlite"), "--package", "requests",
                "--source", "osv", "--log-file", str(log), "--until", FIRST]
        token = "test-secret-do-not-log"
        adapter = FakeAdapter("osv", error=SourceFetchError("osv", "auth", False, token))
        with mock.patch.dict(os.environ, {"GITHUB_TOKEN": token}), contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(main(args, adapter_factory=lambda: ({"osv": adapter}, {})), 1)
        self.assertNotIn(token, out.getvalue())
        self.assertNotIn(token, log.read_text(encoding="utf-8"))
        entry = json.loads(log.read_text(encoding="utf-8"))
        self.assertEqual(entry["exit_code"], 1)
        self.assertIsNone(entry["sources"][0]["through"])

    def test_bad_timestamp_logged(self):
        log = self.root / "runs.jsonl"
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["sync", "--db", str(self.root / "db.sqlite"), "--until", "bad",
                                   "--log-file", str(log)]), 1)
        self.assertEqual(json.loads(log.read_text(encoding="utf-8"))["exit_code"], 1)

    def test_export_cannot_overwrite_database(self):
        db = self.root / "db.sqlite"
        db.write_bytes(b"unchanged")
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(main(["export", "--db", str(db), "--output", str(db)]), 1)
        self.assertEqual(db.read_bytes(), b"unchanged")

    def test_cvss_published_v4_is_fallback_only(self):
        def row(version, value, vector=None):
            return {"source": "ghsa", "source_id": "GHSA-2222-3333-4444",
                    "version": version, "score": value, "vector": vector}
        v4 = row("4.0", 9.0)
        self.assertEqual(score({"cvss": [v4], "kev": True})["priority_score"], 92)
        self.assertEqual(score({"cvss": [v4, row("3.0", 5.0)], "kev": False})["cvss_version"], "3.0")
        self.assertEqual(score({"cvss": [v4, row("3.0", 5), row("3.1", 4)], "kev": False})["cvss_version"], "3.1")
        self.assertIsNone(score({"cvss": [row("4.0", None, "CVSS:4.0/AV:N")], "kev": False})["priority_score"])
        self.assertIsNone(score({"cvss": [row("4.0", 9, "CVSS:3.1/AV:N")], "kev": False})["priority_score"])
        self.assertIsNone(score({"cvss": [v4], "kev": None})["priority_score"])
