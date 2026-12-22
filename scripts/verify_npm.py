"""Offline integration of C with the A npm adapters, after A is merged."""
import argparse
import json
from pathlib import Path
from unittest.mock import Mock

from vuln_aggregator.adapters.ghsa import GhsaAdapter
from vuln_aggregator.adapters.osv import OsvAdapter
from vuln_aggregator.cli import main

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--output", type=Path, required=True)
args = parser.parse_args()
root = args.output
if root.exists():
    raise SystemExit("Use a fresh output directory.")
fixtures = Path(__file__).resolve().parents[1] / "tests" / "fixtures"
osv = json.loads((fixtures / "osv-query-page.json").read_text(encoding="utf-8"))
osv.pop("next_page_token", None)
osv["vulns"][0]["affected"][0]["package"] = {"ecosystem": "npm", "name": "lodash"}
osv["vulns"][0]["affected"][0]["ranges"][0]["type"] = "SEMVER"
ghsa = json.loads((fixtures / "ghsa-advisories-page.json").read_text(encoding="utf-8"))
ghsa[0]["vulnerabilities"][0]["package"] = {"ecosystem": "npm", "name": "lodash"}
osv_request = Mock(return_value=(osv, {}))
ghsa_request = Mock(return_value=(ghsa, {}))
code = main(["daily", "--db", str(root / "npm.sqlite3"), "--ecosystem", "npm",
             "--package", "lodash", "--source", "osv", "--source", "ghsa",
             "--log-file", str(root / "npm.jsonl"), "--report-dir", str(root / "reports"),
             "--until", "2099-01-02T00:00:00Z"],
            adapter_factory=lambda: ({"osv": OsvAdapter(osv_request), "ghsa": GhsaAdapter(ghsa_request)}, {}))
if code != 0:
    raise SystemExit("A npm adapter support is required; merge A before running this test.")
report = json.loads((root / "reports/npm-lodash.json").read_text(encoding="utf-8"))
[item] = report["items"]
assert {ref["source"] for ref in item["sources"]} == {"osv", "ghsa"}
assert all(x["ecosystem"] == "npm" and x["package"] == "lodash" for x in item["affected"])
assert osv_request.call_args.kwargs["body"]["package"] == {"ecosystem": "npm", "name": "lodash"}
assert "ecosystem=npm" in ghsa_request.call_args.args[0]
print("PASS: A OSV/GHSA npm parsers -> C daily -> B aggregate -> per-package JSON (mock HTTP)")
