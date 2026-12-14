from __future__ import annotations

import socket

import httpx
import pytest

from scopestream.config import ProgramConfig
from scopestream.db import Database
from scopestream.gateway import GatewayDeniedError, RequestGateway
from scopestream.recon.identification import identify_technologies
from scopestream.recon.workers import DnsWorker, HttpWorker
from scopestream.repositories import AuditRepository, ObservationRepository, ProgramRepository


def make_program() -> ProgramConfig:
    return ProgramConfig.model_validate({
        "id": "recon-test",
        "name": "Recon Test",
        "authorized": True,
        "scope": {"include": ["127.0.0.1"], "exclude": []},
        "network_policy": {
            "mode": "local_only",
            "allowed_ports": [8000],
            "deny_private_networks": False,
            "max_requests_per_second": 100,
            "max_concurrency": 2,
            "request_timeout_seconds": 2,
        },
    })


def loopback_resolver(_host, _port, _family, _socket_type):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8000))]


@pytest.mark.asyncio
async def test_http_worker_collects_redacted_metadata(tmp_path):
    database = Database(tmp_path / "recon.db")
    database.migrate()
    program = make_program()
    ProgramRepository(database).register(program)
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            headers={
                "Server": "nginx",
                "Set-Cookie": "session=secret",
                "Content-Type": "text/html",
            },
            text="<html><head><title>Test Page</title></head><body>OK</body></html>",
            request=request,
        )
    )
    async with httpx.AsyncClient(transport=transport) as client:
        gateway = RequestGateway(
            program,
            AuditRepository(database),
            resolver=loopback_resolver,
            client=client,
        )
        result = await HttpWorker(
            gateway,
            ObservationRepository(database),
        ).collect("http://127.0.0.1:8000/")

    assert result.status_code == 200
    assert result.title == "Test Page"
    assert "nginx" in result.technologies
    assert result.headers["set-cookie"] == "[REDACTED]"
    assert len(result.content_hash or "") == 64

    rows = ObservationRepository(database).list_for_program(program.id)
    assert len(rows) == 1
    assert rows[0]["observation_type"] == "HTTP_METADATA"


def test_dns_worker_requires_gateway_validation(tmp_path):
    database = Database(tmp_path / "dns.db")
    database.migrate()
    program = make_program()
    ProgramRepository(database).register(program)
    gateway = RequestGateway(
        program,
        AuditRepository(database),
        resolver=loopback_resolver,
    )
    result = DnsWorker(
        gateway,
        ObservationRepository(database),
    ).collect("127.0.0.1")

    assert result.addresses == ["127.0.0.1"]
    assert len(ObservationRepository(database).list_for_program(program.id)) == 1


def test_dns_worker_rejects_out_of_scope_hostname(tmp_path):
    database = Database(tmp_path / "dns.db")
    database.migrate()
    gateway = RequestGateway(
        make_program(),
        AuditRepository(database),
        resolver=loopback_resolver,
    )
    with pytest.raises(GatewayDeniedError, match="outside program scope"):
        DnsWorker(gateway, ObservationRepository(database)).collect("example.com")


def test_technology_identification():
    technologies = identify_technologies(
        {"server": "nginx"},
        "<html><meta name=\"generator\" content=\"Django\"></html>",
    )
    assert technologies == ["django", "nginx"]
