"""Offline verification of commit-to-PR lookup, its cache and failure isolation."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from http.client import IncompleteRead
from pathlib import Path
from unittest.mock import Mock, patch

from support import batch, record
from test_cli import FakeAdapter
from test_fix_links import COMMIT, PR
from vuln_aggregator.adapters.github_pr import MAX_LOOKUPS, resolve_fix_prs
from vuln_aggregator.cli import main
from vuln_aggregator.models import SourceFetchError
from vuln_aggregator.storage import Repository

ROW = {"number": 42, "html_url": PR, "merged_at": "2025-02-01T00:00:00Z", "merge_commit_sha": "a" * 40}


class PullRequestTest(unittest.TestCase):
    def test_exact_merged_commit_in_the_same_repo_only(self):
        for row in [dict(ROW, merged_at=None), dict(ROW, merge_commit_sha="b"*40),
                    dict(ROW, html_url=PR.replace("example", "other")),
                    dict(ROW, number=41), {}, None]:
            with self.subTest(row=row):
                request = Mock(return_value=([row], {}))
                self.assertEqual(resolve_fix_prs([COMMIT], request=request), ({COMMIT: None}, None))
        other = dict(ROW, number=43, html_url=PR[:-1] + "3")
        request = Mock(return_value=([ROW, other], {}))
        self.assertEqual(resolve_fix_prs([COMMIT], request=request), ({COMMIT: None}, None))

    def test_only_known_commit_format_can_trigger_a_request(self):
        request = Mock(return_value=([ROW], {}))
        invalid = [PR, COMMIT[:-1], COMMIT.replace("github.com", "github.com@evil.test")]
        resolve_fix_prs(invalid, request=request)
        request.assert_not_called()
        result, warning = resolve_fix_prs([COMMIT, COMMIT], request=request)
        request.assert_called_once_with("https://api.github.com/repos/example/demo/commits/" + "a"*40 + "/pulls")
        self.assertEqual(result, {COMMIT: PR})
        self.assertIsNone(warning)

    def test_large_batch_makes_progress_and_misses_expire(self):
        commits = {f"https://github.com/example/demo/commit/{i:040x}" for i in range(MAX_LOOKUPS + 1)}
        request = Mock(return_value=([], {}))
        with Repository() as repo:
            pairs, warning = resolve_fix_prs(repo.pending_fix_commits(commits), request=request)
            self.assertIn("limit", warning)
            self.assertEqual(request.call_count, MAX_LOOKUPS)
            with patch("vuln_aggregator.storage.time", return_value=100000):
                repo.cache_fix_prs(pairs)
                self.assertEqual(repo.pending_fix_commits(commits), [max(commits)])
            with patch("vuln_aggregator.storage.time", return_value=200000):
                self.assertEqual(repo.pending_fix_commits(commits)[0], max(commits))
                self.assertEqual(len(repo.pending_fix_commits(commits)), MAX_LOOKUPS + 1)

    def test_per_commit_error_and_transient_failures(self):
        other = COMMIT.replace("a"*40, "b"*40)
        last = COMMIT.replace("a"*40, "c"*40)
        for error in [IncompleteRead(b""), SourceFetchError("ghsa", "rate_limited", True, "HTTP 429")]:
            request = Mock(side_effect=[
                SourceFetchError("ghsa", "unavailable", False, "HTTP 404"), ([ROW], {}), error,
            ])
            pairs, warning = resolve_fix_prs([other, COMMIT, last], request=request)
            self.assertEqual(pairs, {other: None, COMMIT: PR})
            self.assertTrue(warning)

    def test_sync_is_opt_in_daily_caches_and_withdrawal_hides_pr(self):
        with tempfile.TemporaryDirectory() as directory, redirect_stdout(io.StringIO()):
            root = Path(directory)
            path = root / "db.sqlite3"
            raw = record(references=[COMMIT], fix_references=[COMMIT])
            adapter = FakeAdapter("osv", records=[raw])
            flags = ["--db", str(path), "--package", "demo-package", "--source", "osv"]
            daily = ["daily", *flags, "--resolve-fix-prs", "--report-dir", directory,
                     "--log-file", str(root / "log.jsonl")]
            report = root / "PyPI-demo-package.json"

            def run(args):
                self.assertEqual(main(args, adapter_factory=lambda: ({"osv": adapter}, {})), 0)

            with patch("vuln_aggregator.adapters.github_pr.JsonClient") as client:
                run(["sync", *flags])
                client.assert_not_called()
                client.return_value.side_effect = [IncompleteRead(b""), ([ROW], {})]
                with redirect_stderr(io.StringIO()) as err:
                    run(daily)
                self.assertIn("lookup incomplete", err.getvalue())
                self.assertEqual(json.loads(report.read_text())["items"][0]["fix_prs"], [])
                run(daily)
                self.assertEqual(json.loads(report.read_text())["items"][0]["fix_prs"], [PR])
                run(daily)
                self.assertEqual(client.return_value.call_count, 2)
            with Repository(path) as repo:
                [item] = repo.query()
                self.assertEqual(item["fix_prs"], [PR])
                self.assertEqual(item["references"], [COMMIT])
                repo.apply_batch(batch([{**raw, "fix_references": []}], day=2))
                self.assertEqual(repo.query()[0]["fix_prs"], [])
