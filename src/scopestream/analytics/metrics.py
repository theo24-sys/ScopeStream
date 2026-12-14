from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ..db import Database


class AnalyticsRepository:
    def __init__(self, database: Database) -> None:
        self.database = database

    def summary(self, program_id: str) -> dict[str, Any]:
        with self.database.connect() as connection:
            observations = connection.execute(
                "SELECT COUNT(*) FROM observations WHERE program_id = ?",
                (program_id,),
            ).fetchone()[0]
            events = connection.execute(
                "SELECT COUNT(*) FROM events WHERE program_id = ?",
                (program_id,),
            ).fetchone()[0]
            ledger_rows = connection.execute(
                "SELECT status FROM test_ledger WHERE program_id = ?",
                (program_id,),
            ).fetchall()
            findings_rows = connection.execute(
                """
                SELECT confirmed_by_researcher, suggested_severity
                FROM findings
                WHERE program_id = ?
                """,
                (program_id,),
            ).fetchall()

        ledger_counts: dict[str, int] = {}
        for row in ledger_rows:
            status = str(row["status"])
            ledger_counts[status] = ledger_counts.get(status, 0) + 1

        severity_counts: dict[str, int] = {}
        confirmed_findings = 0
        for row in findings_rows:
            severity = str(row["suggested_severity"])
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            confirmed_findings += bool(row["confirmed_by_researcher"])

        untested = ledger_counts.get("UNTESTED", 0)
        total_ledger = sum(ledger_counts.values())
        return {
            "program_id": program_id,
            "observation_count": observations,
            "event_count": events,
            "ledger_status_counts": ledger_counts,
            "ledger_completion_percent": (
                round((total_ledger - untested) * 100.0 / total_ledger, 2)
                if total_ledger
                else 0.0
            ),
            "finding_count": len(findings_rows),
            "confirmed_finding_count": confirmed_findings,
            "finding_severity_counts": severity_counts,
        }


class LocalDisclosureImporter:
    """Import explicitly supplied local disclosure exports without network access."""

    def __init__(self, database: Database) -> None:
        self.database = database

    def import_json(self, source: str | Path, program_id: str) -> int:
        path = Path(source)
        if not path.is_file():
            raise ValueError(f"disclosure file not found: {path}")
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise TypeError("disclosure JSON must contain a list")
        with self.database.transaction() as connection:
            for disclosure in data:
                if not isinstance(disclosure, dict):
                    raise TypeError("each disclosure must be an object")
                name = str(disclosure.get("title", "Imported disclosure"))
                source_name = str(disclosure.get("source", path.name))
                connection.execute(
                    """
                    INSERT INTO disclosures(
                        id, program_id, title, source_name, normalized_data, imported_at
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(uuid.uuid4()),
                        program_id,
                        name,
                        source_name,
                        json.dumps(disclosure, sort_keys=True),
                        datetime.now(UTC).isoformat(timespec="microseconds"),
                    ),
                )
        return len(data)
