"""SQLite repository: source evidence, materialized results and atomic checkpoints."""

import json
import sqlite3
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .merge import aggregate
from .models import (
    SOURCES, ImportSummary, Source, SourceBatch, SourceRecord, SyncState,
    Vulnerability, normalize_ecosystem, normalize_package, normalize_record,
    utc_timestamp,
)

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
        self._connection.execute("PRAGMA foreign_keys = ON")
        self._connection.executescript(SCHEMA)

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
            }
            for key, record in sorted(records.items()):
                row = connection.execute(
                    "SELECT payload FROM source_records WHERE source = ? AND source_id = ?",
                    (source, key),
                ).fetchone()
                payload = _json(record)
                if row is None:
                    connection.execute("INSERT INTO source_records VALUES (?, ?, ?)", (source, key, payload))
                    summary["inserted"] += 1
                elif _older(record, json.loads(row[0])) or row[0] == payload:
                    summary["unchanged"] += 1
                else:
                    connection.execute(
                        "UPDATE source_records SET payload = ? WHERE source = ? AND source_id = ?",
                        (payload, source, key),
                    )
                    summary["updated"] += 1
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
            if source == "cisa_kev":
                previous = connection.execute("SELECT through FROM kev_snapshot").fetchone()
                if previous is None or datetime.fromisoformat(through) >= datetime.fromisoformat(previous[0]):
                    snapshot: SourceBatch = {
                        "source": "cisa_kev", "scope_key": scope_key, "mode": "snapshot",
                        "through": through, "records": list(records.values()),
                    }
                    connection.execute(
                        "INSERT OR REPLACE INTO kev_snapshot VALUES (1, ?, ?)", (through, _json(snapshot))
                    )
            self._rebuild()
            now = datetime.now(UTC).isoformat().replace("+00:00", "Z")
            connection.execute(
                """INSERT INTO sync_state VALUES (?, ?, ?, ?)
                ON CONFLICT(source, scope_key) DO UPDATE SET
                    through = excluded.through, last_success_at = excluded.last_success_at""",
                (source, scope_key, through, now),
            )
        return summary

    def _rebuild(self) -> None:
        records = [
            json.loads(row[0]) for row in self._connection.execute(
                "SELECT payload FROM source_records ORDER BY source, source_id"
            )
        ]
        snapshot = self._connection.execute("SELECT payload FROM kev_snapshot").fetchone()
        results = aggregate(records, kev_snapshot=json.loads(snapshot[0]) if snapshot else None)
        self._connection.execute("DELETE FROM vulnerabilities")
        self._connection.executemany(
            "INSERT INTO vulnerabilities VALUES (?, ?)",
            [(item["canonical_id"], _json(item)) for item in results],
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
        if ecosystem is None and package is None:
            return results
        return [
            item for item in results
            if any(
                (ecosystem is None or affected["ecosystem"] == ecosystem)
                and (package is None or affected["package"] == normalize_package(package, affected["ecosystem"]))
                for affected in item["affected"]
            )
        ]
