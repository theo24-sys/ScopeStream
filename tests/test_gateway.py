import socket

import httpx
import pytest

from scopestream.config import ProgramConfig
from scopestream.db import Database
from scopestream.gateway import GatewayDeniedError, RequestGateway
from scopestream.repositories import AuditRepository


def make_program(**overrides):
    data = {
        "id": "test",
        "name": "Test",
        "authorized": True,
        "scope": {"include": ["127.0.0.1"], "exclude": []},
        "network_policy": {
            "mode": "local_only",
            "allowed_ports": [8000],
            "deny_private_networks": False,
            "max_requests_per_second": 100.0,
            "max_concurrency": 1,
            "request_timeout_seconds": 1.0,
        },
    }
    data.update(overrides)
    return ProgramConfig.model_validate(data)


def resolver_for_loopback(_host, _port, _family, _socket_type):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8000))]


@pytest.mark.asyncio
async def test_gateway_allows_authorized_local_request(tmp_path):
    database = Database(tmp_path / "gateway.db")
    database.migrate()
    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, json={"ok": True}, request=request)
    )
    async with httpx.AsyncClient(transport=transport) as client:
        gateway = RequestGateway(
            make_program(),
            AuditRepository(database),
            resolver=resolver_for_loopback,
            client=client,
        )
        response = await gateway.get("http://127.0.0.1:8000/status")
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_gateway_rejects_out_of_scope_request(tmp_path):
    database = Database(tmp_path / "gateway.db")
    database.migrate()
    gateway = RequestGateway(
        make_program(),
        AuditRepository(database),
        resolver=resolver_for_loopback,
    )
    with pytest.raises(GatewayDeniedError, match="outside program scope"):
        await gateway.get("http://example.com:8000/status")


@pytest.mark.asyncio
async def test_gateway_rejects_redirect_outside_scope(tmp_path):
    database = Database(tmp_path / "gateway.db")
    database.migrate()
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            302,
            headers={"location": "http://example.com:8000/next"},
            request=request,
        )
    )
    async with httpx.AsyncClient(
        transport=transport,
        follow_redirects=False,
    ) as client:
        gateway = RequestGateway(
            make_program(),
            AuditRepository(database),
            resolver=resolver_for_loopback,
            client=client,
        )
        with pytest.raises(GatewayDeniedError, match="outside program scope"):
            await gateway.get("http://127.0.0.1:8000/start")


@pytest.mark.asyncio
async def test_gateway_rejects_public_dns_resolution(tmp_path):
    database = Database(tmp_path / "gateway.db")
    database.migrate()

    def public_resolver(_host, _port, _family, _socket_type):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 8000))]

    gateway = RequestGateway(
        make_program(),
        AuditRepository(database),
        resolver=public_resolver,
    )
    with pytest.raises(GatewayDeniedError, match="outside local-only policy"):
        await gateway.get("http://127.0.0.1:8000/status")
