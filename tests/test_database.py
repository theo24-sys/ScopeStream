from pathlib import Path

from scopestream.config import load_program_config
from scopestream.db import Database
from scopestream.repositories import ObservationRepository, ProgramRepository


def test_observation_history_is_append_only(tmp_path):
    database = Database(tmp_path / "test.db")
    database.migrate()
    program = load_program_config(
        Path(__file__).parents[1] / "config" / "examples" / "local-program.yaml"
    )
    ProgramRepository(database).register(program)
    observations = ObservationRepository(database)

    first = observations.append(
        program.id, "127.0.0.1", "HTTP_STATUS", "test", "SUCCESS", {"status": 200}
    )
    second = observations.append(
        program.id, "127.0.0.1", "HTTP_STATUS", "test", "SUCCESS", {"status": 404}
    )

    rows = observations.list_for_program(program.id)
    assert [row["id"] for row in rows] == [first, second]
    assert rows[0]["normalized_data"] == {"status": 200}
    assert rows[1]["normalized_data"] == {"status": 404}


def test_transaction_rolls_back(tmp_path):
    database = Database(tmp_path / "transaction.db")
    database.migrate()
    try:
        with database.transaction() as connection:
            connection.execute(
                "INSERT INTO audit_log(occurred_at, action, outcome, metadata_json)"
                " VALUES (?, ?, ?, ?)",
                ("2026-01-01T00:00:00Z", "test", "success", "{}"),
            )
            raise RuntimeError("force rollback")
    except RuntimeError:
        pass

    with database.connect() as connection:
        count = connection.execute(
            "SELECT COUNT(*) AS count FROM audit_log"
        ).fetchone()["count"]
    assert count == 0
