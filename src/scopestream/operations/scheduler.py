from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from ..db import Database


class LocalScheduler:
    """Small bounded in-process scheduler for explicit Phase 8 jobs."""

    def __init__(self, database: Database) -> None:
        self.database = database
        self._lock = threading.Lock()
        self._running = True
        self.recover_interrupted()

    def recover_interrupted(self) -> int:
        with self.database.transaction() as connection:
            cursor = connection.execute(
                """
                UPDATE jobs
                SET status = 'INTERRUPTED',
                    last_outcome = 'interrupted at process restart'
                WHERE status = 'RUNNING'
                """
            )
            return cursor.rowcount

    def stop(self) -> None:
        self._running = False

    def register(
        self,
        name: str,
        program_id: str | None,
        interval_seconds: int,
        task: Callable[[], dict[str, Any]],
    ) -> str:
        if interval_seconds < 60:
            raise ValueError("minimum scheduled interval is 60 seconds")
        job_id = str(uuid.uuid4())
        next_run = datetime.now(UTC) + timedelta(seconds=interval_seconds)
        try:
            with self.database.transaction() as connection:
                connection.execute(
                """
                INSERT INTO jobs(
                    id, name, program_id, status, next_run_at,
                    last_run_at, last_outcome, metadata_json
                )
                VALUES (?, ?, ?, ?, ?, NULL, NULL, ?)
                """,
                    (
                        job_id,
                        name,
                        program_id,
                        "REGISTERED",
                        next_run.isoformat(timespec="microseconds"),
                        json.dumps({"interval_seconds": interval_seconds}, sort_keys=True),
                    ),
                )
        except sqlite3.IntegrityError as exc:
            raise ValueError("duplicate active job name and program") from exc
        with self._lock:
            if not self._running:
                raise RuntimeError("scheduler has been stopped")
        return job_id
