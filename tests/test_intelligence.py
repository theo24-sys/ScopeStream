from pathlib import Path

import httpx
import pytest

from scopestream.config import load_program_config
from scopestream.db import Database
from scopestream.gateway import RequestGateway
from scopestream.intelligence.events import EventEngine, EventRepository
from scopestream.recon.javascript import JavaScriptWorker
from scopestream.repositories import AuditRepository, ObservationRepository, ProgramRepository
from tests.test_recon import loopback_resolver


def test_event_engine_detects_status_technology_and_reprocessing_is_idempotent(tmp_path):
    database = Database(tmp_path / "events.db")
    database.migrate()
    program = load_program_config(
        Path(__file__).parents[1] / "config" / "examples" / "local-program.yaml"
    )
    ProgramRepository(database).register(program)
    observations = ObservationRepository(database)
    observations.append(
        program.id,
        "127.0.0.1",
        "HTTP_METADATA",
        "test",
        "SUCCESS",
        {"status_code": 200, "technologies": ["nginx"]},
    )
    observations.append(
        program.id,
        "127.0.0.1",
        "HTTP_METADATA",
        "test",
        "SUCCESS",
        {"status_code": 404, "technologies": ["apache"]},
    )

    rows = observations.list_for_program(program.id)
    engine = EventEngine(database)
    first = engine.process(rows)
    second = engine.process(rows)
    events = EventRepository(database).list_for_program(program.id)

    assert len(first) > 0
    assert len(second) == len(first)
    types = [event["event_type"] for event in events]
    assert "ASSET_DISCOVERED" in types
    assert "HTTP_STATUS_CHANGED" in types
    assert "TECHNOLOGY_CHANGED" in types
    assert types.count("HTTP_STATUS_CHANGED") == 1
    assert types.count("TECHNOLOGY_CHANGED") == 1


@pytest.mark.asyncio
async def test_javascript_worker_discovers_scripts_endpoints_and_parameters(tmp_path):
    database = Database(tmp_path / "javascript.db")
    database.migrate()
    program = load_program_config(
        Path(__file__).parents[1] / "config" / "examples" / "local-program.yaml"
    )
    ProgramRepository(database).register(program)

    def transport(request):
        if request.url.path == "/":
            return httpx.Response(
                200,
                text='<html><a href="/api/items?token=test">link</a>'
                     '<script src="/app.js"></script></html>',
                request=request,
            )
        return httpx.Response(
            200,
            text='fetch("/api/users"); const url="/api/items?id=1";',
            headers={"Content-Type": "application/javascript"},
            request=request,
        )

    async with httpx.AsyncClient(transport=httpx.MockTransport(transport)) as client:
        gateway = RequestGateway(
            program,
            AuditRepository(database),
            resolver=loopback_resolver,
            client=client,
        )
        results = await JavaScriptWorker(
            gateway,
            ObservationRepository(database),
        ).collect_page("http://127.0.0.1:8000/")

    assert len(results) == 1
    assert results[0]["url"] == "http://127.0.0.1:8000/app.js"
    assert "id" in results[0]["parameters"]
    assert "/api/users" in " ".join(results[0]["endpoints"])

    observations = ObservationRepository(database).list_for_program(program.id)
    types = [row["observation_type"] for row in observations]
    assert "APPLICATION_SURFACE" in types
    assert "JAVASCRIPT_DISCOVERED" in types
