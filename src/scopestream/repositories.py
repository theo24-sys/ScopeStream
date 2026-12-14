from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from .config import ProgramConfig
from .db import Database


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


class ProgramRepository:
    def __init__(self, database: Database) -> None:
        self.database = database

    def register(self, program: ProgramConfig) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO programs(id, name, config_json, registered_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    name = excluded.name,
                    config_json = excluded.config_json
                """,
                (
                    program.id,
                    program.name,
                    program.model_dump_json(),
                    utc_now(),
                ),
            )

    def get(self, program_id: str) -> dict[str, Any] | None:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT id, name, config_json, registered_at FROM programs WHERE id = ?",
                (program_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "config": json.loads(row["config_json"]),
            "registered_at": row["registered_at"],
        }


class ObservationRepository:
    def __init__(self, database: Database) -> None:
        self.database = database

    def append(
        self,
        program_id: str,
        asset_identifier: str,
        observation_type: str,
        source: str,
        collection_status: str,
        normalized_data: dict[str, Any],
        content_hash: str | None = None,
    ) -> str:
        observation_id = str(uuid.uuid4())
        asset_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"{program_id}:{asset_identifier}"))
        observed_at = utc_now()
        with self.database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO assets(id, program_id, identifier, first_seen)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(id) DO NOTHING
                """,
                (asset_id, program_id, asset_identifier, observed_at),
            )
            connection.execute(
                """
                INSERT INTO observations(
                    id, program_id, asset_id, observed_at, observation_type,
                    source, collection_status, normalized_data, content_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    observation_id,
                    program_id,
                    asset_id,
                    observed_at,
                    observation_type,
                    source,
                    collection_status,
                    json.dumps(normalized_data, sort_keys=True),
                    content_hash,
                ),
            )
        return observation_id

    def list_for_program(self, program_id: str) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            rows = connection.execute(
                """
                SELECT o.id, o.program_id, a.identifier AS asset_identifier,
                       o.observed_at, o.observation_type, o.source,
                       o.collection_status, o.normalized_data, o.content_hash
                FROM observations o
                JOIN assets a ON a.id = o.asset_id
                WHERE o.program_id = ?
                ORDER BY o.observed_at ASC
                """,
                (program_id,),
            ).fetchall()
        return [
            {
                **dict(row),
                "normalized_data": json.loads(row["normalized_data"]),
            }
            for row in rows
        ]


class AuditRepository:
    def __init__(self, database: Database) -> None:
        self.database = database

    def record(
        self,
        action: str,
        outcome: str,
        program_id: str | None = None,
        target: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> None:
        with self.database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO audit_log(
                    occurred_at, program_id, action, target, outcome, metadata_json
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    utc_now(),
                    program_id,
                    action,
                    target,
                    outcome,
                    json.dumps(metadata or {}, sort_keys=True),
                ),
            )
