from __future__ import annotations

from pathlib import Path
from typing import Any

from ..db import Database


class HealthChecker:
    def __init__(self, database: Database) -> None:
        self.database = database

    def check(self) -> dict[str, Any]:
        with self.database.connect() as connection:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()[0]
            foreign_keys = connection.execute("PRAGMA foreign_key_check").fetchall()
            table_count = connection.execute(
                "SELECT COUNT(*) FROM sqlite_schema WHERE type = 'table'"
            ).fetchone()[0]
        return {
            "database": str(self.database.path),
            "database_exists": Path(self.database.path).is_file(),
            "integrity_check": integrity,
            "foreign_key_violations": len(foreign_keys),
            "table_count": table_count,
            "healthy": integrity == "ok" and not foreign_keys,
        }
