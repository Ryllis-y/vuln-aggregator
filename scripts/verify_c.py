"""Member C: deterministic offline acceptance (not scheduler evidence)."""
import json
from pathlib import Path

from vuln_aggregator.cli import main
from vuln_aggregator.models import SourceFetchError
from vuln_aggregator.storage import Repository

FIRST = "2099-01-01T00:00:00Z"
SECOND = "2099-01-02T00:00:00Z"
THIRD = "2099-01-03T00:00:00Z"
CVE = "CVE-2099-9200"


def record(source, source_id, *, package=True, cve=CVE):
    return {
        "source": source, "source_id": source_id, "aliases": [cve],
        "affected": [{"ecosystem": "npm", "package": "lodash",
                      "ranges": [{"kind": "expression", "expression": "<4.17.21"}],
                      "fixed_versions": ["4.17.21"]}] if package else [],
        "cvss": [{"version": "4.0", "vector": None, "score": 8.0}] if source == "ghsa" else [],
        "references": ["https://example.com/synthetic-advisory"],
        "updated_at": FIRST, "withdrawn_at": None,
    }


class FixtureAdapter:
    def __init__(self, source, records, failure=False):
        self.source, self.records, self.failure = source, records, failure

    def fetch(self, scope):
        if self.failure:
            raise SourceFetchError(self.source, "timeout", True, "synthetic timeout")
        return {
            "source": self.source, "scope_key": scope["scope_key"],
            "mode": "snapshot" if self.source == "cisa_kev" else "incremental",
            "through": scope["until"], "records": self.records,
        }


def adapters(fail=False):
    return {
        "osv": FixtureAdapter("osv", [record("osv", "OSV-2099-9200")], fail),
        "ghsa": FixtureAdapter("ghsa", [record("ghsa", "GHSA-2222-3333-4444")]),
        "cisa_kev": FixtureAdapter("cisa_kev", [record("cisa_kev", "CVE-2099-9201", package=False,
                                                      cve="CVE-2099-9201")]),
    }, {}


def run(root: Path):
    root.mkdir(parents=True, exist_ok=True)
    db, log, reports = root / "fixture.sqlite3", root / "fixture-sync.jsonl", root / "reports"
    if db.exists() or log.exists() or reports.exists():
        raise ValueError("Use a fresh output directory")
    daily = ["daily", "--db", str(db), "--ecosystem", "npm", "--package", "lodash",
             "--source", "osv", "--source", "ghsa", "--source", "cisa_kev",
             "--log-file", str(log), "--report-dir", str(reports)]
    for cutoff in (FIRST, SECOND):
        assert main([*daily, "--until", cutoff], adapter_factory=adapters) == 0
    report = reports / "npm-lodash.json"
    previous = report.read_bytes()
    assert main([*daily, "--until", THIRD], adapter_factory=lambda: adapters(True)) == 1
    assert report.read_bytes() == previous
    lines = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    assert [line["exit_code"] for line in lines] == [0, 0, 1]
    assert all(line["mode"] == "offline_fixture" and line["trigger"] == "manual" for line in lines)
    assert all(s["since"] == FIRST and s["through"] == SECOND for s in lines[1]["sources"])
    assert lines[2]["sources"][0]["through"] == SECOND
    assert lines[2]["sources"][0]["status"] == "failed"
    [item] = json.loads(previous)["items"]
    assert item["canonical_id"] == CVE
    assert len(item["sources"]) == 2
    assert item["priority"]["cvss_version"] == "4.0" and item["priority"]["priority_score"] == 64
    export = root / "package-only.json"
    assert main(["export", "--db", str(db), "--only-packages", "--output", str(export)]) == 0
    assert len(json.loads(export.read_text(encoding="utf-8"))["items"]) == 1
    with Repository(db) as repo:
        assert len(repo.query()) == 2
        assert repo.get_sync_state("osv", "pkg:npm:lodash")["through"] == SECOND
    return log, report


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    log, report = run(args.output)
    print(f"PASS: offline fixture; log={log}, report={report}")
