import json
from pathlib import Path

import pytest
from cryptography.fernet import Fernet

from scopestream.analytics.metrics import AnalyticsRepository, LocalDisclosureImporter
from scopestream.config import load_program_config
from scopestream.db import Database
from scopestream.operations.backup import BackupManager
from scopestream.operations.health import HealthChecker
from scopestream.operations.scheduler import LocalScheduler
from scopestream.repositories import ObservationRepository, ProgramRepository
from scopestream.research.repositories import ResearchRepository


def make_database(tmp_path):
    database = Database(tmp_path / "operations.db")
    database.migrate()
    program = load_program_config(
        Path(__file__).parents[1] / "config" / "examples" / "local-program.yaml"
    )
    ProgramRepository(database).register(program)
    return database, program


def test_analytics_derive_from_stored_work(tmp_path):
    database, program = make_database(tmp_path)
    ObservationRepository(database).append(
        program.id,
        "127.0.0.1",
        "HTTP_METADATA",
        "test",
        "SUCCESS",
        {"status": 200},
    )
    ResearchRepository(database).upsert_ledger(
        program.id,
        "127.0.0.1",
        "authentication",
        "TESTED",
    )
    ResearchRepository(database).create_finding(
        program_id=program.id,
        asset_identifier="127.0.0.1",
        title="Test",
        classification="CWE-1",
        description="Description",
        reproduction="Manual",
        impact="Impact",
        remediation="Fix",
        suggested_severity="LOW",
        confirmed_by_researcher=True,
    )

    metrics = AnalyticsRepository(database).summary(program.id)
    assert metrics["observation_count"] == 1
    assert metrics["ledger_status_counts"]["TESTED"] == 1
    assert metrics["confirmed_finding_count"] == 1
    assert metrics["ledger_completion_percent"] == 100.0


def test_backup_health_and_restore(tmp_path):
    database, _program = make_database(tmp_path)
    backup = tmp_path / "backups" / "scope.db"
    created = BackupManager(database).create(backup)
    assert len(created["sha256"]) == 64
    assert HealthChecker(database).check()["healthy"] is True

    restored = tmp_path / "restored" / "scope.db"
    BackupManager(database).restore(backup, restored)
    assert restored.is_file()
    assert HealthChecker(Database(restored)).check()["healthy"] is True


def test_local_disclosure_import_has_no_network(tmp_path):
    database, program = make_database(tmp_path)
    source = tmp_path / "disclosures.json"
    source.write_text(
        json.dumps([{"title": "Local disclosure", "source": "authorized fixture"}]),
        encoding="utf-8",
    )
    count = LocalDisclosureImporter(database).import_json(source, program.id)
    assert count == 1
    with database.connect() as connection:
        row = connection.execute(
            "SELECT title, source_name FROM disclosures WHERE program_id = ?",
            (program.id,),
        ).fetchone()
    assert row["title"] == "Local disclosure"
    assert row["source_name"] == "authorized fixture"


def test_scheduler_registers_explicit_interval(tmp_path):
    database, program = make_database(tmp_path)
    scheduler = LocalScheduler(database)
    job_id = scheduler.register(
        "health-check",
        program.id,
        60,
        lambda: {"status": "not-executed"},
    )
    assert len(job_id) == 36
    with pytest.raises(ValueError, match="minimum scheduled interval"):
        scheduler.register("too-fast", program.id, 59, dict)
    with pytest.raises(ValueError, match="duplicate active job"):
        scheduler.register("health-check", program.id, 60, dict)


def test_encrypted_backup_wrong_key_fails(tmp_path, monkeypatch):
    database, _program = make_database(tmp_path)
    key = Fernet.generate_key().decode("ascii")
    monkeypatch.setenv("SCOPESTREAM_BACKUP_KEY", key)
    encrypted = tmp_path / "backup.db.enc"
    manager = BackupManager(database)
    created = manager.create_encrypted(encrypted)
    assert encrypted.read_bytes()[:20] != b"SQLite format 3\x00"
    assert len(created["sha256"]) == 64

    restored = tmp_path / "restored.db"
    result = manager.restore_encrypted(encrypted, restored)
    assert restored.is_file()
    assert len(result["sha256"]) == 64

    monkeypatch.setenv("SCOPESTREAM_BACKUP_KEY", Fernet.generate_key().decode("ascii"))
    with pytest.raises(ValueError, match="cannot be decrypted"):
        manager.restore_encrypted(encrypted, tmp_path / "wrong-key.db")


def test_interrupted_job_is_marked_on_restart(tmp_path):
    database, program = make_database(tmp_path)
    with database.transaction() as connection:
        connection.execute(
            """
            INSERT INTO jobs(
                id, name, program_id, status, next_run_at,
                last_run_at, last_outcome, metadata_json
            )
            VALUES (?, ?, ?, 'RUNNING', NULL, NULL, NULL, '{}')
            """,
            ("job-1", "interrupted", program.id),
        )
    scheduler = LocalScheduler(database)
    assert scheduler.recover_interrupted() == 0
    with database.connect() as connection:
        status = connection.execute(
            "SELECT status FROM jobs WHERE id = 'job-1'"
        ).fetchone()["status"]
    assert status == "INTERRUPTED"
