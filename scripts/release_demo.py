"""Run a local-only ScopeStream demonstration.

Usage:
  python scripts/release_demo.py
"""

from __future__ import annotations

import asyncio
import json
import os
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from cryptography.fernet import Fernet

from scopestream.config import ProgramConfig
from scopestream.db import Database
from scopestream.evidence.storage import EvidenceVault
from scopestream.gateway import RequestGateway
from scopestream.intelligence.events import EventEngine
from scopestream.recon.workers import HttpWorker
from scopestream.reporting.generator import ReportGenerator
from scopestream.repositories import (
    AuditRepository,
    ObservationRepository,
    ProgramRepository,
)
from scopestream.research.repositories import ResearchRepository


class Handler(BaseHTTPRequestHandler):
    version = "1"

    def do_GET(self) -> None:
        body = b"<html><title>Authorized Local App</title><p>Training response</p></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Server", "nginx")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


async def main() -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = int(server.server_address[1])
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as temp_directory:
        root = Path(temp_directory)
        database = Database(root / "demo.db")
        database.migrate()
        program = ProgramConfig.model_validate({
            "id": "local-demo",
            "name": "Authorized Local Demonstration",
            "authorized": True,
            "scope": {"include": ["127.0.0.1"], "exclude": []},
            "network_policy": {
                "mode": "local_only",
                "allowed_ports": [port],
                "deny_private_networks": False,
                "max_requests_per_second": 10,
                "max_concurrency": 2,
                "request_timeout_seconds": 2,
            },
        })
        ProgramRepository(database).register(program)

        gateway = RequestGateway(program, AuditRepository(database))
        observations = ObservationRepository(database)
        http = HttpWorker(gateway, observations)
        first = await http.collect(f"http://127.0.0.1:{port}/")
        second = await http.collect(f"http://127.0.0.1:{port}/")
        await gateway.close()

        engine_events = EventEngine(database).process(
            observations.list_for_program(program.id)
        )
        repository = ResearchRepository(database)
        finding_id = repository.create_finding(
            program_id=program.id,
            asset_identifier="127.0.0.1",
            title="Authorized local training finding",
            classification="CWE-200",
            description="Manually validated in the local training application.",
            reproduction="Use the local demonstration server and approved steps.",
            impact="Training-only impact.",
            remediation="Apply the demonstrated remediation in the training application.",
            suggested_severity="LOW",
            confirmed_by_researcher=True,
            evidence_ids=[],
        )
        evidence_source = root / "evidence.txt"
        evidence_source.write_text("Authorization: Bearer demo-secret", encoding="utf-8")
        evidence_key = Fernet.generate_key().decode("ascii")
        os.environ["SCOPESTREAM_EVIDENCE_KEY"] = evidence_key
        evidence = EvidenceVault(database, root / "evidence").store(
            program.id,
            evidence_source,
            "authorized local demonstration",
            finding_id,
        )
        finding = next(
            item
            for item in repository.list_findings(program.id)
            if item["id"] == finding_id
        )
        finding["evidence_ids"] = [evidence["id"]]
        report = ReportGenerator(database, root / "reports").generate(finding)

        print(json.dumps({
            "http_statuses": [first.status_code, second.status_code],
            "events_generated": len(engine_events),
            "finding_id": finding_id,
            "report": report["path"],
        }, sort_keys=True))

    server.shutdown()
    server.server_close()


if __name__ == "__main__":
    asyncio.run(main())
