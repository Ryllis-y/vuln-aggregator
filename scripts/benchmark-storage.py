"""Reproduce full-rebuild vs incremental import timings on synthetic data."""

import argparse
import hashlib
import json
import platform
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
from time import perf_counter

from vuln_aggregator.merge import aggregate
from vuln_aggregator.storage import Repository, _json


class FullRebuildRepository(Repository):
    """Reference implementation of the v0.1.0 materialization strategy."""

    def _refresh(self, changed, kev_changed):
        connection = self._connection
        records = [json.loads(row[0]) for row in connection.execute(
            "SELECT payload FROM source_records ORDER BY source, source_id"
        )]
        results = aggregate(records, kev_snapshot=self._snapshot())
        connection.execute("DELETE FROM vulnerabilities")
        connection.executemany(
            "INSERT INTO vulnerabilities VALUES (?, ?)",
            ((item["canonical_id"], _json(item)) for item in results),
        )


def record(i, updated=False):
    return {
        "source": "osv", "source_id": f"TEST-{i:06d}",
        "aliases": [f"CVE-2099-{1000+i}"],
        "affected": [{"ecosystem": "PyPI", "package": "benchmark",
                      "ranges": [{"kind": "events", "events": [{"introduced": "0"},
                                                               {"fixed": "2.0" if updated else "1.0"}]}],
                      "fixed_versions": ["2.0" if updated else "1.0"]}],
        "cvss": [], "references": [],
        "updated_at": f"2099-01-{'02' if updated else '01'}T00:00:00Z",
        "withdrawn_at": None,
    }


def batch(records, day):
    return {"source": "osv", "scope_key": "benchmark", "mode": "incremental",
            "through": f"2099-01-{day:02d}T00:00:00Z", "records": records}


def run(repository_type, path, size, updates):
    with repository_type(path) as repo:
        start = perf_counter()
        repo.apply_batch(batch([record(i) for i in range(size)], 1))
        initial = perf_counter() - start
        update = batch([record(i, updated=True) for i in range(updates)], 2)
        start = perf_counter()
        summary = repo.apply_batch(update)
        elapsed = perf_counter() - start
        start = perf_counter()
        replay = repo.apply_batch(update)
        replay_time = perf_counter() - start
        assert summary["updated"] == updates and replay["unchanged"] == updates
        assert repo.get_sync_state("osv", "benchmark")["through"] == update["through"]
        digest = hashlib.sha256()
        # Iterate canonical rows instead of materializing all results in RAM.
        count = 0
        for (payload,) in repo._connection.execute("SELECT payload FROM vulnerabilities ORDER BY canonical_id"):
            digest.update(payload.encode("utf-8") + b"\n")
            count += 1
        assert count == size
        assert repo._connection.execute("SELECT count(*) FROM source_records").fetchone()[0] == size
        return {"initial_seconds": round(initial, 4), "update_seconds": round(elapsed, 4),
                "replay_seconds": round(replay_time, 4), "rows": count, "sha256": digest.hexdigest()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--size", type=int, default=100000)
    parser.add_argument("--updates", type=int, default=100)
    args = parser.parse_args()
    if not 1 <= args.updates <= args.size:
        parser.error("require 1 <= updates <= size")
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        baseline = run(FullRebuildRepository, root / "full.sqlite3", args.size, args.updates)
        print("full rebuild:", json.dumps(baseline), flush=True)
        incremental = run(Repository, root / "incremental.sqlite3", args.size, args.updates)
        print("incremental:", json.dumps(incremental), flush=True)
    assert baseline["sha256"] == incremental["sha256"]
    print(json.dumps({"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                      "platform": platform.platform(), "size": args.size, "updates": args.updates,
                      "same_result": True, "update_speedup": round(
                        baseline["update_seconds"] / max(incremental["update_seconds"], 0.0001), 2)},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
