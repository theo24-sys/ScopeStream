from __future__ import annotations

import json
import uuid
from collections import defaultdict
from datetime import UTC, datetime
from typing import Any

from ..db import Database


class EventRepository:
    def __init__(self, database: Database) -> None:
        self.database = database

    def append(
        self,
        program_id: str,
        event_type: str,
        normalized_data: dict[str, Any],
        asset_identifier: str | None = None,
        source_observation_ids: list[str] | None = None,
    ) -> str:
        event_id = str(uuid.uuid4())
        detected_at = datetime.now(UTC).isoformat(timespec="microseconds")
        asset_id = None
        if asset_identifier is not None:
            asset_id = str(
                uuid.uuid5(uuid.NAMESPACE_URL, f"{program_id}:{asset_identifier}")
            )

        with self.database.transaction() as connection:
            existing = connection.execute(
                """
                SELECT id FROM events
                WHERE program_id = ? AND event_type = ?
                  AND source_observation_ids = ?
                  AND (? IS NULL OR asset_id = ?)
                LIMIT 1
                """,
                (
                    program_id,
                    event_type,
                    json.dumps(source_observation_ids or [], sort_keys=True),
                    asset_id,
                    asset_id,
                ),
            ).fetchone()
            if existing is not None:
                return str(existing["id"])
            if asset_identifier is not None:
                connection.execute(
                    """
                    INSERT INTO assets(id, program_id, identifier, first_seen)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(id) DO NOTHING
                    """,
                    (asset_id, program_id, asset_identifier, detected_at),
                )
            connection.execute(
                """
                INSERT INTO events(
                    id, program_id, asset_id, event_type, detected_at,
                    source_observation_ids, normalized_data
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    program_id,
                    asset_id,
                    event_type,
                    detected_at,
                    json.dumps(source_observation_ids or [], sort_keys=True),
                    json.dumps(normalized_data, sort_keys=True),
                ),
            )
        return event_id

    def list_for_program(self, program_id: str) -> list[dict[str, Any]]:
        with self.database.connect() as connection:
            rows = connection.execute(
                """
                SELECT e.id, e.program_id, a.identifier AS asset_identifier,
                       e.event_type, e.detected_at,
                       e.source_observation_ids, e.normalized_data
                FROM events e
                LEFT JOIN assets a ON a.id = e.asset_id
                WHERE e.program_id = ?
                ORDER BY e.detected_at ASC
                """,
                (program_id,),
            ).fetchall()
        return [
            {
                **dict(row),
                "source_observation_ids": json.loads(row["source_observation_ids"]),
                "normalized_data": json.loads(row["normalized_data"]),
            }
            for row in rows
        ]


class EventEngine:
    def __init__(self, database: Database) -> None:
        self.database = database
        self.events = EventRepository(database)

    def process(self, observations: list[dict[str, Any]]) -> list[str]:
        by_asset: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for observation in observations:
            by_asset[str(observation["asset_identifier"])].append(observation)

        event_ids: list[str] = []
        for asset_identifier, asset_observations in by_asset.items():
            asset_observations.sort(key=lambda row: str(row["observed_at"]))
            program_id = str(asset_observations[0]["program_id"])
            event_ids.extend(
                self._process_asset(program_id, asset_identifier, asset_observations)
            )
        return event_ids

    def _process_asset(
        self,
        program_id: str,
        asset_identifier: str,
        observations: list[dict[str, Any]],
    ) -> list[str]:
        ids: list[str] = []
        ids.append(
            self.events.append(
                program_id,
                "ASSET_DISCOVERED",
                {"reason": "first stored observation"},
                asset_identifier,
                [str(observations[0]["id"])],
            )
        )

        previous_http: dict[str, Any] | None = None
        previous_tech: dict[str, Any] | None = None
        previous_hash: dict[str, Any] | None = None
        previous_cert: dict[str, Any] | None = None

        for observation in observations:
            observation_type = str(observation["observation_type"])
            data = observation["normalized_data"]
            source_id = str(observation["id"])

            if observation_type == "HTTP_METADATA":
                if (
                    previous_http is not None
                    and previous_http["status_code"] != data["status_code"]
                ):
                    ids.append(
                        self.events.append(
                            program_id,
                            "HTTP_STATUS_CHANGED",
                            {
                                "from": previous_http["status_code"],
                                "to": data["status_code"],
                            },
                            asset_identifier,
                            [str(previous_http["_observation_id"]), source_id],
                        )
                    )
                previous_http = {**data, "_observation_id": source_id}

                technologies = sorted(data.get("technologies", []))
                if previous_tech is not None:
                    previous_values = previous_tech["technologies"]
                    if previous_values != technologies:
                        ids.append(
                            self.events.append(
                                program_id,
                                "TECHNOLOGY_CHANGED",
                                {
                                    "from": previous_values,
                                    "to": technologies,
                                },
                                asset_identifier,
                                [str(previous_tech["_observation_id"]), source_id],
                            )
                        )
                previous_tech = {
                    "technologies": technologies,
                    "_observation_id": source_id,
                }

            if observation_type == "TLS_CERTIFICATE":
                fingerprint = data.get("sha256_fingerprint")
                if previous_cert is not None and previous_cert["fingerprint"] != fingerprint:
                    ids.append(
                        self.events.append(
                            program_id,
                            "CERTIFICATE_CHANGED",
                            {
                                "from": previous_cert["fingerprint"],
                                "to": fingerprint,
                            },
                            asset_identifier,
                            [str(previous_cert["_observation_id"]), source_id],
                        )
                    )
                previous_cert = {
                    "fingerprint": fingerprint,
                    "_observation_id": source_id,
                }

            if observation_type in {"JAVASCRIPT_DISCOVERED", "JAVASCRIPT_HASH_CHANGED"}:
                content_hash = data.get("content_hash")
                if previous_hash is not None and previous_hash["content_hash"] != content_hash:
                    ids.append(
                        self.events.append(
                            program_id,
                            "JAVASCRIPT_HASH_CHANGED",
                            {
                                "from": previous_hash["content_hash"],
                                "to": content_hash,
                                "url": data.get("url"),
                            },
                            asset_identifier,
                            [str(previous_hash["_observation_id"]), source_id],
                        )
                    )
                elif previous_hash is None:
                    ids.append(
                        self.events.append(
                            program_id,
                            "JAVASCRIPT_DISCOVERED",
                            {"url": data.get("url"), "content_hash": content_hash},
                            asset_identifier,
                            [source_id],
                        )
                    )
                previous_hash = {
                    "content_hash": content_hash,
                    "_observation_id": source_id,
                }

            for endpoint in data.get("endpoints", []):
                ids.append(
                    self.events.append(
                        program_id,
                        "ENDPOINT_DISCOVERED",
                        {"url": endpoint},
                        asset_identifier,
                        [source_id],
                    )
                )
            for parameter in data.get("parameters", []):
                ids.append(
                    self.events.append(
                        program_id,
                        "PARAMETER_DISCOVERED",
                        {"name": parameter},
                        asset_identifier,
                        [source_id],
                    )
                )
        return ids
