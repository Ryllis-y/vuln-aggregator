"""SQLite repository: source evidence, materialized results and atomic checkpoints."""

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from time import time
from typing import Any

from .merge import aggregate, apply_kev_state, identifiers
from .models import (
    SOURCES, ImportSummary, Source, SourceBatch, SourceRecord, SyncState,
    Vulnerability, normalize_ecosystem, normalize_package, normalize_record,
    utc_timestamp,
)

SCHEMA_VERSION = 1
RecordKey = tuple[str, str]

SCHEMA = """
CREATE TABLE IF NOT EXISTS source_records (
    source TEXT NOT NULL,
    source_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (source, source_id)
);
CREATE TABLE IF NOT EXISTS record_scopes (
    source TEXT NOT NULL,
    source_id TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    PRIMARY KEY (source, source_id, scope_key),
    FOREIGN KEY (source, source_id) REFERENCES source_records(source, source_id)
        ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS scopes_by_range ON record_scopes(source, scope_key);
CREATE TABLE IF NOT EXISTS vulnerabilities (
    canonical_id TEXT PRIMARY KEY,
    payload TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sync_state (
    source TEXT NOT NULL,
    scope_key TEXT NOT NULL,
    through TEXT NOT NULL,
    last_success_at TEXT NOT NULL,
    PRIMARY KEY (source, scope_key)
);
CREATE TABLE IF NOT EXISTS kev_snapshot (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    through TEXT NOT NULL,
    payload TEXT NOT NULL
);
-- The effective active inputs (including the authoritative KEV snapshot)
-- and their explicit identifiers form an indexed alias graph.
CREATE TABLE IF NOT EXISTS aggregation_inputs (
    source TEXT NOT NULL,
    source_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (source, source_id)
);
CREATE TABLE IF NOT EXISTS aggregation_identifiers (
    identifier TEXT NOT NULL,
    source TEXT NOT NULL,
    source_id TEXT NOT NULL,
    PRIMARY KEY (identifier, source, source_id),
    FOREIGN KEY (source, source_id) REFERENCES aggregation_inputs(source, source_id)
        ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS identifiers_by_record
    ON aggregation_identifiers(source, source_id);
CREATE TABLE IF NOT EXISTS aggregation_members (
    source TEXT NOT NULL,
    source_id TEXT NOT NULL,
    canonical_id TEXT NOT NULL REFERENCES vulnerabilities(canonical_id) ON DELETE CASCADE,
    PRIMARY KEY (source, source_id, canonical_id)
);
CREATE INDEX IF NOT EXISTS members_by_vulnerability ON aggregation_members(canonical_id);
"""


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False, separators=(",", ":"))


def _older(incoming: SourceRecord, previous: SourceRecord) -> bool:
    before, after = previous["updated_at"], incoming["updated_at"]
    return bool(before and (not after or datetime.fromisoformat(after) < datetime.fromisoformat(before)))


class Repository:
    """Own one connection; use as a context manager or call close()."""

    def __init__(self, path: str | Path = ":memory:"):
        self._connection = sqlite3.connect(str(path))
        connection = self._connection
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            version = connection.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise ValueError(f"Unsupported database schema version: {version}")
            if version == 0:
                # The legacy schema had user_version=0. Create and backfill
                # the derived indexes atomically, without changing evidence
                # or successful sync checkpoints.
                connection.executescript("BEGIN IMMEDIATE;\n" + SCHEMA)
                with connection:
                    version = connection.execute("PRAGMA user_version").fetchone()[0]
                    if version == 0:
                        self._rebuild()
                        connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
                    elif version != SCHEMA_VERSION:
                        raise ValueError(f"Unsupported database schema version: {version}")
        except BaseException:
            connection.close()
            raise

    def close(self) -> None:
        self._connection.close()

    def __enter__(self) -> "Repository":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def get_sync_state(self, source: Source, scope_key: str) -> SyncState | None:
        row = self._connection.execute(
            "SELECT through, last_success_at FROM sync_state WHERE source = ? AND scope_key = ?",
            (source, scope_key),
        ).fetchone()
        return {"through": row[0], "last_success_at": row[1]} if row else None

    def apply_batch(self, batch: SourceBatch) -> ImportSummary:
        source, scope_key, mode = batch["source"], batch["scope_key"], batch["mode"]
        if source not in SOURCES or mode not in ("snapshot", "incremental"):
            raise ValueError("Invalid batch source or mode")
        if not isinstance(scope_key, str) or not scope_key.strip():
            raise ValueError("Expected a non-empty scope_key")
        if source == "cisa_kev" and mode != "snapshot":
            raise ValueError("CISA KEV requires a complete catalog snapshot")
        through = utc_timestamp(batch["through"])
        if not isinstance(batch["records"], list):
            raise ValueError("Expected a list of source records")
        records: dict[str, SourceRecord] = {}
        for raw in batch["records"]:
            record = normalize_record(raw)
            if record["source"] != source:
                raise ValueError("Record source must match its batch")
            key = record["source_id"]
            if key in records and records[key] != record:
                raise ValueError(f"Conflicting duplicate source_id in batch: {key}")
            records[key] = record
        summary: ImportSummary = dict(inserted=0, updated=0, removed=0, unchanged=0)
        connection = self._connection
        # Serialize writers before checking checkpoints or scope memberships.
        connection.execute("BEGIN IMMEDIATE")
        with connection:
            previous_state = self.get_sync_state(source, scope_key)
            if previous_state and datetime.fromisoformat(through) < datetime.fromisoformat(previous_state["through"]):
                raise ValueError("Batch through would move the checkpoint backwards")
            old_ids = {
                row[0] for row in connection.execute(
                    "SELECT source_id FROM record_scopes WHERE source = ? AND scope_key = ?",
                    (source, scope_key),
                )
            } if mode == "snapshot" else set()
            changed: set[RecordKey] = set()
            for key, record in sorted(records.items()):
                row = connection.execute(
                    "SELECT payload FROM source_records WHERE source = ? AND source_id = ?",
                    (source, key),
                ).fetchone()
                payload = _json(record)
                if row is None:
                    connection.execute("INSERT INTO source_records VALUES (?, ?, ?)", (source, key, payload))
                    summary["inserted"] += 1
                    changed.add((source, key))
                elif _older(record, json.loads(row[0])) or row[0] == payload:
                    summary["unchanged"] += 1
                else:
                    connection.execute(
                        "UPDATE source_records SET payload = ? WHERE source = ? AND source_id = ?",
                        (payload, source, key),
                    )
                    summary["updated"] += 1
                    changed.add((source, key))
                connection.execute(
                    "INSERT OR IGNORE INTO record_scopes VALUES (?, ?, ?)", (source, key, scope_key)
                )
            if mode == "snapshot":
                for key in sorted(old_ids - records.keys()):
                    connection.execute(
                        "DELETE FROM record_scopes WHERE source = ? AND source_id = ? AND scope_key = ?",
                        (source, key, scope_key),
                    )
                    cursor = connection.execute(
                        """DELETE FROM source_records WHERE source = ? AND source_id = ?
                        AND NOT EXISTS (
                            SELECT 1 FROM record_scopes WHERE source = ? AND source_id = ?
                        )""", (source, key, source, key),
                    )
                    summary["removed"] += cursor.rowcount
                    if cursor.rowcount:
                        changed.add((source, key))
            kev_changed = False
            if source == "cisa_kev":
                previous = connection.execute("SELECT through, payload FROM kev_snapshot").fetchone()
                if previous is None or datetime.fromisoformat(through) >= datetime.fromisoformat(previous[0]):
                    snapshot: SourceBatch = {
                        "source": "cisa_kev", "scope_key": scope_key, "mode": "snapshot",
                        "through": through, "records": [records[key] for key in sorted(records)],
                    }
                    payload = _json(snapshot)
                    if previous is None or previous[1] != payload:
                        connection.execute(
                            "INSERT OR REPLACE INTO kev_snapshot VALUES (1, ?, ?)", (through, payload)
                        )
                        kev_changed = True
                # Older overlapping KEV scopes do not change the effective graph.
                changed.clear()
            self._refresh(changed, kev_changed)
            now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
            connection.execute(
                """INSERT INTO sync_state VALUES (?, ?, ?, ?)
                ON CONFLICT(source, scope_key) DO UPDATE SET
                    through = excluded.through, last_success_at = excluded.last_success_at""",
                (source, scope_key, through, now),
            )
        return summary

    def _snapshot(self) -> SourceBatch | None:
        row = self._connection.execute("SELECT payload FROM kev_snapshot").fetchone()
        return json.loads(row[0]) if row else None

    def _write_results(self, results: list[Vulnerability]) -> None:
        connection = self._connection
        connection.executemany(
            "INSERT INTO vulnerabilities VALUES (?, ?)",
            [(item["canonical_id"], _json(item)) for item in results],
        )
        connection.executemany(
            "INSERT INTO aggregation_members VALUES (?, ?, ?)",
            ((ref["source"], ref["source_id"], item["canonical_id"])
             for item in results for ref in item["sources"]),
        )

    def _index_inputs(self, records: list[SourceRecord]) -> None:
        active = [record for record in records if record["withdrawn_at"] is None]
        self._connection.executemany(
            "INSERT INTO aggregation_inputs VALUES (?, ?, ?)",
            ((record["source"], record["source_id"], _json(record)) for record in active),
        )
        self._connection.executemany(
            "INSERT INTO aggregation_identifiers VALUES (?, ?, ?)",
            ((identifier, record["source"], record["source_id"])
             for record in active for identifier in sorted(identifiers(record))),
        )

    def _rebuild(self) -> None:
        """Full rebuild for migration, first import or a changed KEV catalog."""
        connection = self._connection
        records = [
            json.loads(row[0]) for row in connection.execute(
                "SELECT payload FROM source_records ORDER BY source, source_id"
            )
        ]
        snapshot = self._snapshot()
        results = aggregate(records, kev_snapshot=snapshot)
        if snapshot is not None:
            records = [record for record in records if record["source"] != "cisa_kev"]
            records.extend(snapshot["records"])
        connection.execute("DELETE FROM aggregation_inputs")
        connection.execute("DELETE FROM vulnerabilities")
        self._index_inputs(records)
        self._write_results(results)

    def _component_keys(self, seeds: set[RecordKey]) -> set[RecordKey]:
        """Find every active record connected by explicit identifiers."""
        connection = self._connection
        found = set(seeds)
        pending = list(seeds)
        seen_identifiers: set[str] = set()
        while pending:
            key = pending.pop()
            for (identifier,) in connection.execute(
                "SELECT identifier FROM aggregation_identifiers WHERE source = ? AND source_id = ?", key
            ):
                if identifier in seen_identifiers:
                    continue
                seen_identifiers.add(identifier)
                for other in connection.execute(
                    "SELECT source, source_id FROM aggregation_identifiers WHERE identifier = ?", (identifier,)
                ):
                    if other not in found:
                        found.add(other)
                        pending.append(other)
        return found

    def _refresh(self, changed: set[RecordKey], kev_changed: bool) -> None:
        connection = self._connection
        if kev_changed:
            # A complete KEV snapshot supplies global absence and as-of time.
            self._rebuild()
            return
        if not changed:
            return
        if not connection.execute("SELECT 1 FROM aggregation_inputs LIMIT 1").fetchone():
            self._rebuild()
            return

        # Preserve the OLD closure before replacing vertices. A removed alias
        # can split an old component; a new alias can join other components.
        old = self._component_keys(changed)
        for key in sorted(changed):
            connection.execute("DELETE FROM aggregation_inputs WHERE source = ? AND source_id = ?", key)
            row = connection.execute("SELECT payload FROM source_records WHERE source = ? AND source_id = ?", key).fetchone()
            if row:
                self._index_inputs([json.loads(row[0])])
        affected = self._component_keys(old | changed)
        # All old materialized groups touched by either closure are removed;
        # unaffected groups and source evidence are left untouched.
        old_results = set()
        records = []
        for key in sorted(affected):
            old_results.update(row[0] for row in connection.execute(
                "SELECT canonical_id FROM aggregation_members WHERE source = ? AND source_id = ?", key
            ))
            row = connection.execute("SELECT payload FROM aggregation_inputs WHERE source = ? AND source_id = ?", key).fetchone()
            if row:
                records.append(json.loads(row[0]))
        connection.executemany(
            "DELETE FROM vulnerabilities WHERE canonical_id = ?", ((key,) for key in sorted(old_results))
        )
        # The subset already contains authoritative KEV evidence. Adding the
        # entire catalog to aggregate() here would reintroduce unrelated rows.
        results = aggregate(records)
        snapshot = self._snapshot()
        if snapshot is not None:
            apply_kev_state(results, snapshot)
        self._write_results(results)

    def _fix_pr_cache(self) -> dict[str, tuple[str | None, int]]:
        """Optional lookup cache. Existing v1 databases need no migration."""
        if not self._connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'fix_pr_cache'"
        ).fetchone():
            return {}
        return {
            url: (pr, checked) for url, pr, checked in self._connection.execute(
                "SELECT commit_url, pr_url, checked_at FROM fix_pr_cache"
            )
        }

    def pending_fix_commits(self, commits: set[str]) -> list[str]:
        # Try unseen commits first. Refresh misses after one day, oldest first,
        # so one large package cannot permanently block the end of the queue.
        cache = self._fix_pr_cache()
        cutoff = time() - 86400
        candidates = []
        for commit in commits:
            pr, checked = cache.get(commit, (None, 0))
            if pr is None and checked < cutoff:
                candidates.append((checked, commit))
        return [commit for _, commit in sorted(candidates)]

    def cache_fix_prs(self, pairs: dict[str, str | None]) -> None:
        if not pairs:
            return
        with self._connection as db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS fix_pr_cache "
                "(commit_url TEXT PRIMARY KEY, pr_url TEXT, checked_at INTEGER NOT NULL)"
            )
            checked_at = int(time())
            db.executemany(
                """INSERT INTO fix_pr_cache (commit_url, pr_url, checked_at) VALUES (?, ?, ?)
                   ON CONFLICT(commit_url) DO UPDATE SET
                   pr_url = excluded.pr_url, checked_at = excluded.checked_at
                   WHERE fix_pr_cache.pr_url IS NULL""",
                [(url, pr, checked_at) for url, pr in pairs.items()],
            )

    def query(
        self, ecosystem: str | None = None, package: str | None = None
    ) -> list[Vulnerability]:
        if ecosystem is not None:
            ecosystem = normalize_ecosystem(ecosystem)
        # Evaluate both predicates against one affected item, not separate packages.
        results = [
            json.loads(row[0]) for row in self._connection.execute(
                "SELECT payload FROM vulnerabilities ORDER BY canonical_id"
            )
        ]
        if ecosystem is not None or package is not None:
            results = [
                item for item in results
                if any(
                    (ecosystem is None or affected["ecosystem"] == ecosystem)
                    and (package is None or affected["package"] == normalize_package(package, affected["ecosystem"]))
                    for affected in item["affected"]
                )
            ]
        # Attach cached links only while the corresponding tagged commit
        # is still present. Old rows cannot infer fixes from untyped URLs.
        cache = self._fix_pr_cache() if any(item.get("fix_commits") for item in results) else {}
        for item in results:
            item.setdefault("fix_prs", [])
            commits = item.setdefault("fix_commits", [])
            if commits:
                matches = {cache[c][0] for c in commits if c in cache and cache[c][0]}
                item["fix_prs"] = sorted(set(item["fix_prs"]) | matches)
        return results
