from __future__ import annotations

import datetime
import ipaddress
import json
import socket
import ssl
import threading
from pathlib import Path

import httpx
import pytest
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from scopestream.config import ProgramConfig
from scopestream.db import Database
from scopestream.evidence.storage import EvidenceError, EvidenceVault, redact_json, redact_text
from scopestream.gateway import GatewayDeniedError, PinnedAsyncTransport, RequestGateway
from scopestream.recon.workers import TlsWorker
from scopestream.repositories import AuditRepository, ObservationRepository, ProgramRepository


def make_program(**network_overrides):
    network = {
        "mode": "local_only",
        "allowed_ports": [8000],
        "deny_private_networks": False,
        "max_requests_per_second": 100,
        "max_concurrency": 2,
        "request_timeout_seconds": 2,
        "allow_untrusted_tls": False,
    }
    network.update(network_overrides)
    return ProgramConfig.model_validate({
        "id": "security-test",
        "name": "Security Test",
        "authorized": True,
        "scope": {"include": ["127.0.0.1"], "exclude": []},
        "network_policy": network,
    })


def create_certificate(
    tmp_path: Path,
    *,
    name: str,
    san_ip: str = "127.0.0.1",
    self_signed: bool = True,
    expired: bool = False,
) -> tuple[Path, Path]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(
            now - datetime.timedelta(days=1) if expired else now + datetime.timedelta(days=30)
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(san_ip))]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / f"{name}-cert.pem"
    key_path = tmp_path / f"{name}-key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def start_tls_server(cert_path: Path, key_path: Path) -> tuple[int, threading.Thread]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)

    def serve() -> None:
        try:
            connection, _ = listener.accept()
            try:
                with context.wrap_socket(connection, server_side=True) as tls:
                    tls.recv(1024)
            except (ssl.SSLError, ConnectionResetError, ConnectionAbortedError):
                connection.close()
        finally:
            listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, thread


def start_plain_server() -> tuple[int, threading.Thread]:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    def serve() -> None:
        try:
            connection, _ = listener.accept()
            connection.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
            connection.close()
        finally:
            listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return port, thread


@pytest.mark.asyncio
async def test_pinned_transport_uses_validated_address_and_original_sni(tmp_path):
    database = Database(tmp_path / "pin.db")
    database.migrate()

    async def capture(request: httpx.Request) -> httpx.Response:
        assert request.url.host == "127.0.0.1"
        assert request.headers["host"] == "127.0.0.1:8000"
        assert request.extensions["sni_hostname"] == "127.0.0.1"
        return httpx.Response(200, request=request)

    transport = PinnedAsyncTransport(
        {"127.0.0.1": "127.0.0.1"},
        httpx.MockTransport(capture),
    )
    async with httpx.AsyncClient(transport=transport) as client:
        response = await client.get("http://127.0.0.1:8000/status")
    assert response.status_code == 200


@pytest.mark.asyncio
async def test_mixed_dns_answers_reject_prohibited_address(tmp_path):
    database = Database(tmp_path / "mixed.db")
    database.migrate()

    def mixed_resolver(_host, _port, _family, _socket_type):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8000)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 8000)),
        ]

    gateway = RequestGateway(
        make_program(),
        AuditRepository(database),
        resolver=mixed_resolver,
    )
    with pytest.raises(GatewayDeniedError, match="not permitted"):
        await gateway.get("http://127.0.0.1:8000/status")


@pytest.mark.asyncio
async def test_dns_answer_change_does_not_trigger_second_resolution(tmp_path):
    database = Database(tmp_path / "rebind.db")
    database.migrate()
    calls = 0

    def changing_resolver(_host, _port, _family, _socket_type):
        nonlocal calls
        calls += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 8000))]

    transport = httpx.MockTransport(
        lambda request: httpx.Response(200, request=request)
    )
    async with httpx.AsyncClient(transport=transport) as supplied:
        gateway = RequestGateway(
            make_program(),
            AuditRepository(database),
            resolver=changing_resolver,
            client=supplied,
        )
        response = await gateway.get("http://127.0.0.1:8000/status")
    assert response.status_code == 200
    assert calls == 1


def test_ipv4_mapped_ipv6_is_normalized_for_policy():
    mapped = ipaddress.ip_address("::ffff:127.0.0.1")
    assert isinstance(mapped, ipaddress.IPv6Address)
    normalized = mapped.ipv4_mapped
    assert normalized == ipaddress.ip_address("127.0.0.1")
    assert normalized.is_loopback


def test_tls_verification_is_required_by_default(tmp_path):
    database = Database(tmp_path / "tls.db")
    database.migrate()
    from scopestream.repositories import ObservationRepository

    gateway = RequestGateway(make_program(), AuditRepository(database))
    worker = TlsWorker(gateway, ObservationRepository(database))
    context = worker._create_tls_context()
    assert context.check_hostname is True
    assert context.verify_mode == ssl.CERT_REQUIRED


def test_explicit_untrusted_tls_is_disabled_only_for_training(tmp_path):
    database = Database(tmp_path / "tls-training.db")
    database.migrate()
    from scopestream.repositories import ObservationRepository

    gateway = RequestGateway(
        make_program(allow_untrusted_tls=True),
        AuditRepository(database),
    )
    worker = TlsWorker(gateway, ObservationRepository(database))
    context = worker._create_tls_context()
    assert context.check_hostname is False
    assert context.verify_mode == ssl.CERT_NONE


def test_local_tls_trusted_expired_mismatch_and_self_signed(tmp_path):
    trusted_cert, trusted_key = create_certificate(
        tmp_path,
        name="127.0.0.1",
        san_ip="127.0.0.1",
    )
    port, thread = start_tls_server(trusted_cert, trusted_key)
    database = Database(tmp_path / "tls-valid.db")
    database.migrate()
    program = make_program(tls_ca_file=str(trusted_cert), allowed_ports=[port])
    gateway = RequestGateway(program, AuditRepository(database))
    worker = TlsWorker(gateway, ObservationRepository(database))
    result = worker._certificate("127.0.0.1", port, "127.0.0.1")
    assert result.sha256_fingerprint
    thread.join(timeout=2)

    expired_cert, expired_key = create_certificate(
        tmp_path,
        name="expired",
        san_ip="127.0.0.1",
        expired=True,
    )
    expired_port, expired_thread = start_tls_server(expired_cert, expired_key)
    expired_worker = TlsWorker(
        RequestGateway(
            make_program(tls_ca_file=str(expired_cert), allowed_ports=[expired_port]),
            AuditRepository(database),
        ),
        ObservationRepository(database),
    )
    with pytest.raises((ssl.SSLCertVerificationError, ssl.SSLError)):
        expired_worker._certificate("127.0.0.1", expired_port, "127.0.0.1")
    expired_thread.join(timeout=2)

    mismatch_cert, mismatch_key = create_certificate(
        tmp_path,
        name="mismatch",
        san_ip="127.0.0.2",
    )
    mismatch_port, mismatch_thread = start_tls_server(mismatch_cert, mismatch_key)
    mismatch_worker = TlsWorker(
        RequestGateway(
            make_program(tls_ca_file=str(mismatch_cert), allowed_ports=[mismatch_port]),
            AuditRepository(database),
        ),
        ObservationRepository(database),
    )
    with pytest.raises((ssl.SSLCertVerificationError, ssl.SSLError)):
        mismatch_worker._certificate("127.0.0.1", mismatch_port, "127.0.0.1")
    mismatch_thread.join(timeout=2)


def test_missing_and_untrusted_certificates_fail_by_default(tmp_path):
    plain_port, plain_thread = start_plain_server()
    database = Database(tmp_path / "tls-missing.db")
    database.migrate()
    worker = TlsWorker(
        RequestGateway(
            make_program(allowed_ports=[plain_port]),
            AuditRepository(database),
        ),
        ObservationRepository(database),
    )
    with pytest.raises((ssl.SSLError, ssl.SSLCertVerificationError, ssl.CertificateError, ConnectionAbortedError, ConnectionResetError)):
        worker._certificate("127.0.0.1", plain_port, "127.0.0.1")
    plain_thread.join(timeout=2)

    cert_path, key_path = create_certificate(
        tmp_path,
        name="127.0.0.1",
        san_ip="127.0.0.1",
    )
    self_signed_port, self_signed_thread = start_tls_server(cert_path, key_path)
    untrusted_worker = TlsWorker(
        RequestGateway(
            make_program(allowed_ports=[self_signed_port]),
            AuditRepository(database),
        ),
        ObservationRepository(database),
    )
    with pytest.raises((ssl.SSLCertVerificationError, ssl.SSLError)):
        untrusted_worker._certificate("127.0.0.1", self_signed_port, "127.0.0.1")
    self_signed_thread.join(timeout=2)


def test_nested_json_credentials_are_redacted():
    source = json.dumps({
        "request": {
            "headers": {"Authorization": "Bearer abc.def"},
            "body": {"password": "hunter2", "nested": {"access_token": "secret-token"}},
        },
        "ordinary": "keep-me",
    })
    redacted, changed = redact_json(source)
    assert changed is True
    parsed = json.loads(redacted)
    assert parsed["request"]["body"]["password"] == "[REDACTED]"
    assert parsed["request"]["body"]["nested"]["access_token"] == "[REDACTED]"
    assert parsed["request"]["headers"]["Authorization"] == "[REDACTED]"
    assert parsed["ordinary"] == "keep-me"


def test_authorization_cookies_basic_bearer_and_queries_are_redacted():
    source = (
        "Authorization: Bearer top-secret\r\n"
        "Cookie: session=abc123\r\n"
        "Authorization: Basic dXNlcjpwYXNz\r\n"
        "https://127.0.0.1/item?api_key=abc123&name=normal\r\n"
        "password=hunter2\n"
    )
    redacted, changed = redact_text(source)
    assert changed is True
    assert "top-secret" not in redacted
    assert "abc123" not in redacted
    assert "dXNlcjpwYXNz" not in redacted
    assert "hunter2" not in redacted
    assert "name=normal" in redacted


def test_evidence_rejects_symlink_source(tmp_path, monkeypatch):
    database = Database(tmp_path / "evidence.db")
    database.migrate()
    program = make_program()
    ProgramRepository(database).register(program)
    monkeypatch.setenv("SCOPESTREAM_EVIDENCE_KEY", Fernet.generate_key().decode("ascii"))

    target = tmp_path / "target.txt"
    target.write_text("safe", encoding="utf-8")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symbolic links unavailable")

    vault = EvidenceVault(database, tmp_path / "evidence")
    with pytest.raises(EvidenceError, match="symbolic-link"):
        vault.store(program.id, link, "test")
