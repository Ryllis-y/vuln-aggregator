"""CLI tests (member C): demo, query, export and sync wiring, offline only."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

from support import record
from vuln_aggregator.cli import build_parser, main
from vuln_aggregator.models import SourceFetchError
from vuln_aggregator.storage import Repository

FIXTURES = Path(__file__).parent / "fixtures"


class FakeAdapter:
    def __init__(self, source, *, records=(), error=None):
        self.source = source
        self._records = list(records)
        self._error = error
        self.scopes = []

    def fetch(self, scope):
        self.scopes.append(scope)
        if self._error is not None:
            raise self._error
        return {
            "source": self.source,
            "scope_key": scope["scope_key"],
            "mode": "incremental",
            "through": scope["until"],
            "records": list(self._records),
        }


def run(argv):
    output, errors = io.StringIO(), io.StringIO()
    with redirect_stdout(output), redirect_stderr(errors):
        code = main(argv)
    return code, output.getvalue()


class CliTest(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.database = self.root / "vulnerabilities.sqlite3"
        with Repository(self.database) as repository:
            for item in json.loads((FIXTURES / "source-batches.json").read_text(encoding="utf-8")):
                repository.apply_batch(item)

    def test_export_writes_the_scored_report(self):
        output = self.root / "report.json"
        code, text = run(["export", "--db", str(self.database), "--output", str(output)])

        self.assertEqual(code, 0)
        self.assertIn("wrote 1 item", text)
        report = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(report["schema_version"], "1.0")
        [item] = report["items"]
        self.assertEqual(item["canonical_id"], "CVE-2099-9001")
        self.assertEqual(item["priority"]["priority_score"], 60.0)
        self.assertEqual(item["priority"]["status"], "scored")

    def test_query_prints_priority_and_filters_packages(self):
        code, text = run([
            "query", "--db", str(self.database),
            "--ecosystem", "pypi", "--package", "Demo_Package",
        ])
        self.assertEqual(code, 0)
        self.assertIn("CVE-2099-9001", text)
        self.assertIn("60.0", text)

        code, text = run(["query", "--db", str(self.database), "--package", "nope"])
        self.assertEqual(code, 0)
        self.assertIn("no vulnerabilities matched", text)

    def test_query_json_matches_the_report_contract(self):
        code, text = run(["query", "--db", str(self.database), "--json"])
        self.assertEqual(code, 0)
        report = json.loads(text)
        self.assertEqual(report["schema_version"], "1.0")
        self.assertEqual([item["canonical_id"] for item in report["items"]], ["CVE-2099-9001"])

    def test_query_limit_truncates_the_list(self):
        code, text = run(["query", "--db", str(self.database), "--json", "--limit", "0"])
        self.assertEqual(code, 0)
        self.assertEqual(len(json.loads(text)["items"]), 1)

    def test_demo_runs_the_offline_fixture(self):
        output = self.root / "demo.json"
        code, _ = run(["demo", "--input", str(FIXTURES / "source-records.json"), "--output", str(output)])
        self.assertEqual(code, 0)
        report = json.loads(output.read_text(encoding="utf-8"))
        self.assertEqual(report["items"][0]["canonical_id"], "CVE-2099-9001")
        # The fixture has no KEV snapshot, so the contract forbids guessing.
        self.assertEqual(report["items"][0]["priority"]["status"], "needs_review")

    def test_demo_rejects_a_non_array_fixture(self):
        bad = self.root / "bad.json"
        bad.write_text('{"vulns": []}', encoding="utf-8")
        code, _ = run(["demo", "--input", str(bad)])
        self.assertEqual(code, 1)

    def test_sync_uses_the_injected_adapters_and_exit_code(self):
        adapter = FakeAdapter("osv", records=[record("osv", "PYSEC-2099-9", "CVE-2099-9100")])
        with mock.patch("vuln_aggregator.cli.build_adapters", return_value=({"osv": adapter}, {})):
            code, text = run([
                "sync", "--db", str(self.database), "--package", "demo-package",
                "--source", "osv", "--until", "2099-03-01T00:00:00Z",
            ])

        self.assertEqual(code, 0)
        self.assertIn("1 ok", text)
        self.assertEqual(adapter.scopes[0]["until"], "2099-03-01T00:00:00Z")
        with Repository(self.database) as repository:
            self.assertIn("CVE-2099-9100", [item["canonical_id"] for item in repository.query()])

    def test_sync_reports_partial_failure_with_exit_code_one(self):
        failing = FakeAdapter("osv", error=SourceFetchError("osv", "auth", False, "denied"))
        working = FakeAdapter("ghsa", records=[record("ghsa", "GHSA-2222-3333-4444", "CVE-2099-9001")])
        with mock.patch(
            "vuln_aggregator.cli.build_adapters",
            return_value=({"osv": failing, "ghsa": working}, {}),
        ):
            code, text = run([
                "sync", "--db", str(self.database), "--package", "demo-package",
                "--source", "osv", "--source", "ghsa",
            ])

        self.assertEqual(code, 1)
        self.assertIn("kind=auth", text)

    def test_sync_reports_missing_adapter_as_unavailable(self):
        with mock.patch(
            "vuln_aggregator.cli.build_adapters",
            return_value=({}, {"osv": "adapter module not available"}),
        ):
            code, text = run([
                "sync", "--db", str(self.database), "--package", "demo-package", "--source", "osv",
            ])

        self.assertEqual(code, 1)
        self.assertIn("unavailable", text)
        self.assertIn("adapter module not available", text)

    def test_sync_rejects_a_bad_timestamp(self):
        with mock.patch("vuln_aggregator.cli.build_adapters", return_value=({}, {})):
            code, _ = run([
                "sync", "--db", str(self.database), "--package", "x",
                "--source", "osv", "--until", "yesterday",
            ])
        self.assertEqual(code, 1)

    def test_sync_json_summary(self):
        adapter = FakeAdapter("osv", records=[])
        with mock.patch("vuln_aggregator.cli.build_adapters", return_value=({"osv": adapter}, {})):
            code, text = run([
                "sync", "--db", str(self.database), "--package", "demo-package",
                "--source", "osv", "--json",
            ])
        self.assertEqual(code, 0)
        payload = json.loads(text)
        self.assertEqual(payload["sources"][0]["source"], "osv")
        self.assertEqual(payload["sources"][0]["status"], "ok")

    def test_parser_exposes_the_documented_commands(self):
        parser = build_parser()
        self.assertTrue(parser.parse_args(["demo"]))
        self.assertTrue(parser.parse_args(["sync", "--source", "all", "--package", "requests"]))
        self.assertTrue(parser.parse_args(["query", "--package", "requests"]))
        self.assertTrue(parser.parse_args(["export", "--output", "r.json"]))


if __name__ == "__main__":
    unittest.main()
