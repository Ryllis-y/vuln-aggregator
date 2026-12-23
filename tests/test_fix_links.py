"""Fix links must be evidence-backed and usable without a network connection."""

import io
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path

from support import batch, record
from vuln_aggregator.cli import main
from vuln_aggregator.merge import aggregate
from vuln_aggregator.storage import Repository

PR = "https://github.com/example/demo/pull/42"
COMMIT = "https://github.com/example/demo/commit/" + "a" * 40


class FixLinksTest(unittest.TestCase):
    def test_deduplicate_tagged_links_without_rewriting_references(self):
        tagged = "https://GitHub.com/Example/Demo/pull/42/?ref=advisory#discussion"
        other = PR + "1"
        a = record(references=[PR, other, COMMIT], fix_references=[PR, COMMIT])
        b = record("nvd", "CVE-2099-9001", references=[tagged], fix_references=[tagged])
        [item] = aggregate([b, a])
        self.assertEqual(item["references"], sorted([tagged, PR, other, COMMIT]))
        self.assertEqual(item["fix_prs"], [PR])
        self.assertEqual(item["fix_commits"], [COMMIT])
        self.assertEqual(aggregate([a, b]), [item])

    def test_untagged_advisory_and_non_pr_urls_are_not_fixes(self):
        bad = [PR + "/commits/abc", PR + "\n", PR + "x", PR.replace("pull", "issues"),
               PR.replace("github.com", "github.com.evil.test"), PR.replace("https:", "http:"),
               "https://github.com/github/advisory-database/pull/2884",
               "https://github.com/example/../pull/1", COMMIT[:-1]]
        [item] = aggregate([record(references=[PR, *bad], fix_references=bad)])
        self.assertEqual(item["fix_prs"], [])
        self.assertEqual(item["fix_commits"], [])
        with self.assertRaises(ValueError):
            aggregate([record(fix_references=[PR])])

    def test_conflicting_aliases_and_withdrawal_cannot_transfer_fix_links(self):
        a = record(aliases=["CVE-2099-9001", "SHARED"], references=[PR], fix_references=[PR])
        b = record("ghsa", "GHSA-TWO", aliases=["CVE-2099-9002", "SHARED"])
        self.assertEqual([v["fix_prs"] for v in aggregate([a, b])], [[PR], []])
        a["withdrawn_at"] = "2099-01-02T00:00:00Z"
        self.assertEqual(aggregate([a, b])[0]["fix_prs"], [])

    def test_same_revision_with_and_without_fix_metadata(self):
        old = record(references=[PR])
        new = {**old, "fix_references": [PR]}
        for inputs in ([old, new], [new, old]):
            self.assertEqual(aggregate(inputs)[0]["fix_prs"], [PR])

    def test_old_database_does_not_promote_references_until_resync(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "v1.sqlite3"
            raw = record(references=[PR])
            with Repository(path) as repo:
                repo.apply_batch(batch([raw]))
                [legacy] = repo.query()
            del legacy["fix_prs"], legacy["fix_commits"]
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("UPDATE vulnerabilities SET payload = ?", (json.dumps(legacy),))
            with Repository(path) as repo:
                self.assertEqual(repo.query()[0]["fix_prs"], [])
                enriched = {**raw, "fix_references": [PR]}
                self.assertEqual(repo.apply_batch(batch([enriched], day=2))["updated"], 1)
                self.assertEqual(repo.query()[0]["fix_prs"], [PR])
                repo.apply_batch(batch([raw], day=3))
                self.assertEqual(repo.query()[0]["fix_prs"], [])

    def test_query_and_export_filter_before_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            db = str(Path(directory) / "data.sqlite3")
            out = Path(directory) / "report.json"
            with Repository(db) as repo:
                repo.apply_batch(batch([record(), record(source_id="OSV-2", cve="CVE-2099-9002",
                                                         references=[PR], fix_references=[PR])]))
            flags = ["--db", db, "--only-fix-prs"]
            with redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(main(["query", *flags, "--limit", "1"]), 0)
            self.assertIn(f"fix_pr={PR}", stdout.getvalue())
            self.assertNotIn("9001", stdout.getvalue())
            with redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(main(["query", *flags, "--json"]), 0)
            with redirect_stdout(io.StringIO()):
                self.assertEqual(main(["export", *flags, "--output", str(out)]), 0)
            [item] = json.loads(stdout.getvalue())["items"]
            self.assertEqual(item["fix_prs"], [PR])
            self.assertEqual(json.loads(out.read_text())["items"], [item])
