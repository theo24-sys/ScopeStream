from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from ..db import Database


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds")


class ResearchRepository:
    def __init__(self, database: Database) -> None:
        self.database = database

    def upsert_ledger(
        self,
        program_id: str,
        asset_identifier: str,
        test_class: str,
        status: str,
        endpoint: str | None = None,
        notes: str = "",
    ) -> str:
        entry_id = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"{program_id}:{asset_identifier}:{endpoint or ''}:{test_class}",
            )
        )
        with self.database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO test_ledger(
                    id, program_id, asset_identifier, endpoint, test_class,
                    status, notes, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(id) DO UPDATE SET
                    status = excluded.status,
                    notes = excluded.notes,
                    updated_at = excluded.updated_at
                """,
                (
                    entry_id,
                    program_id,
                    asset_identifier,
                    endpoint,
                    test_class,
                    status,
                    notes,
                    utc_now(),
                ),
            )
        return entry_id

    def list_ledger(self, program_id: str) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            rows = connection.execute(
                """
                SELECT id, program_id, asset_identifier, endpoint, test_class,
                       status, notes, updated_at
                FROM test_ledger
                WHERE program_id = ?
                ORDER BY updated_at DESC
                """,
                (program_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def create_finding(
        self,
        program_id: str,
        asset_identifier: str,
        title: str,
        classification: str,
        description: str,
        reproduction: str,
        impact: str,
        remediation: str,
        suggested_severity: str,
        confirmed_by_researcher: bool,
        cvss_score: float | None = None,
        cvss_vector: str | None = None,
        evidence_ids: list[str] | None = None,
    ) -> str:
        finding_id = str(uuid.uuid4())
        with self.database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO findings(
                    id, program_id, asset_identifier, title, classification,
                    description, reproduction, impact, remediation,
                    suggested_severity, cvss_score, cvss_vector,
                    confirmed_by_researcher, evidence_ids_json, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    program_id,
                    asset_identifier,
                    title,
                    classification,
                    description,
                    reproduction,
                    impact,
                    remediation,
                    suggested_severity,
                    cvss_score,
                    cvss_vector,
                    int(confirmed_by_researcher),
                    json.dumps(evidence_ids or [], sort_keys=True),
                    utc_now(),
                ),
            )
        return finding_id

    def list_findings(self, program_id: str) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            rows = connection.execute(
                """
                SELECT * FROM findings
                WHERE program_id = ?
                ORDER BY created_at DESC
                """,
                (program_id,),
            ).fetchall()
        return [
            {
                **dict(row),
                "confirmed_by_researcher": bool(row["confirmed_by_researcher"]),
                "evidence_ids": json.loads(row["evidence_ids_json"]),
            }
            for row in rows
        ]

    def create_playbook(
        self,
        name: str,
        test_class: str,
        steps: list[str],
    ) -> str:
        playbook_id = str(uuid.uuid4())
        with self.database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO playbooks(id, name, test_class, steps_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    playbook_id,
                    name,
                    test_class,
                    json.dumps(steps, sort_keys=True),
                    utc_now(),
                ),
            )
        return playbook_id

    def list_playbooks(self) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            rows = connection.execute(
                """
                SELECT id, name, test_class, steps_json, created_at
                FROM playbooks
                ORDER BY created_at DESC
                """
            ).fetchall()
        return [
            {
                **dict(row),
                "steps": json.loads(row["steps_json"]),
            }
            for row in rows
        ]
