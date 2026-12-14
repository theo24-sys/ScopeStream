from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS programs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    config_json TEXT NOT NULL,
    registered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assets (
    id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL,
    identifier TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    FOREIGN KEY (program_id) REFERENCES programs(id)
);

CREATE TABLE IF NOT EXISTS observations (
    id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL,
    asset_id TEXT NOT NULL,
    observed_at TEXT NOT NULL,
    observation_type TEXT NOT NULL,
    source TEXT NOT NULL,
    collection_status TEXT NOT NULL,
    normalized_data TEXT NOT NULL,
    content_hash TEXT,
    FOREIGN KEY (program_id) REFERENCES programs(id),
    FOREIGN KEY (asset_id) REFERENCES assets(id)
);

CREATE INDEX IF NOT EXISTS idx_observations_asset_time
ON observations(asset_id, observed_at);

CREATE TABLE IF NOT EXISTS events (
    id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL,
    asset_id TEXT,
    event_type TEXT NOT NULL,
    detected_at TEXT NOT NULL,
    source_observation_ids TEXT NOT NULL,
    normalized_data TEXT NOT NULL,
    FOREIGN KEY (program_id) REFERENCES programs(id),
    FOREIGN KEY (asset_id) REFERENCES assets(id)
);

CREATE INDEX IF NOT EXISTS idx_events_program_time
ON events(program_id, detected_at);

CREATE TABLE IF NOT EXISTS test_ledger (
    id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL,
    asset_identifier TEXT NOT NULL,
    endpoint TEXT,
    test_class TEXT NOT NULL,
    status TEXT NOT NULL,
    notes TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    FOREIGN KEY (program_id) REFERENCES programs(id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_test_ledger_unique
ON test_ledger(program_id, asset_identifier, COALESCE(endpoint, ''), test_class);

CREATE TABLE IF NOT EXISTS playbooks (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    test_class TEXT NOT NULL,
    steps_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL,
    asset_identifier TEXT NOT NULL,
    title TEXT NOT NULL,
    classification TEXT NOT NULL,
    description TEXT NOT NULL,
    reproduction TEXT NOT NULL,
    impact TEXT NOT NULL,
    remediation TEXT NOT NULL,
    suggested_severity TEXT NOT NULL,
    cvss_score REAL,
    cvss_vector TEXT,
    confirmed_by_researcher INTEGER NOT NULL DEFAULT 0,
    evidence_ids_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (program_id) REFERENCES programs(id)
);

CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL,
    finding_id TEXT,
    original_name TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    media_type TEXT NOT NULL,
    provenance TEXT NOT NULL,
    redaction_applied INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL,
    FOREIGN KEY (program_id) REFERENCES programs(id),
    FOREIGN KEY (finding_id) REFERENCES findings(id)
);

CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,
    finding_id TEXT NOT NULL,
    format TEXT NOT NULL,
    stored_path TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    generated_at TEXT NOT NULL,
    FOREIGN KEY (finding_id) REFERENCES findings(id)
);

CREATE TABLE IF NOT EXISTS jobs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    program_id TEXT,
    status TEXT NOT NULL,
    next_run_at TEXT,
    last_run_at TEXT,
    last_outcome TEXT,
    metadata_json TEXT NOT NULL,
    FOREIGN KEY (program_id) REFERENCES programs(id)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_active_duplicate
ON jobs(name, COALESCE(program_id, ''))
WHERE status IN ('REGISTERED', 'RUNNING');

CREATE TABLE IF NOT EXISTS disclosures (
    id TEXT PRIMARY KEY,
    program_id TEXT NOT NULL,
    title TEXT NOT NULL,
    source_name TEXT NOT NULL,
    normalized_data TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    FOREIGN KEY (program_id) REFERENCES programs(id)
);

CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at TEXT NOT NULL,
    program_id TEXT,
    action TEXT NOT NULL,
    target TEXT,
    outcome TEXT NOT NULL,
    metadata_json TEXT NOT NULL
);
"""


class Database:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        connection.execute("PRAGMA journal_mode = WAL")
        connection.execute("PRAGMA busy_timeout = 5000")
        return connection

    def migrate(self) -> None:
        with self.connect() as connection:
            connection.executescript(SCHEMA)
            connection.commit()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        connection = self.connect()
        try:
            connection.execute("BEGIN")
            yield connection
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()
