from pathlib import Path

from cryptography.fernet import Fernet

from scopestream.config import load_program_config
from scopestream.db import Database
from scopestream.evidence.storage import EvidenceVault
from scopestream.reporting.generator import ReportGenerator
from scopestream.repositories import ProgramRepository
from scopestream.research.repositories import ResearchRepository


def make_registered_database(tmp_path):
    database = Database(tmp_path / "research.db")
    database.migrate()
    program = load_program_config(
        Path(__file__).parents[1] / "config" / "examples" / "local-program.yaml"
    )
    ProgramRepository(database).register(program)
    return database, program


def test_ledger_and_finding_workflow(tmp_path):
    database, program = make_registered_database(tmp_path)
    repository = ResearchRepository(database)
    ledger_id = repository.upsert_ledger(
        program.id,
        "127.0.0.1",
        "injection",
        "LEAD",
        "/api/items",
        "Sensitive parameter observed",
    )
    finding_id = repository.create_finding(
        program_id=program.id,
        asset_identifier="127.0.0.1",
        title="Stored test finding",
        classification="CWE-79",
        description="Description",
        reproduction="Steps supplied by researcher",
        impact="Impact",
        remediation="Remediation",
        suggested_severity="MEDIUM",
        confirmed_by_researcher=True,
        cvss_score=6.1,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    )

    ledger = repository.list_ledger(program.id)
    findings = repository.list_findings(program.id)
    assert ledger[0]["id"] == ledger_id
    assert ledger[0]["status"] == "LEAD"
    assert findings[0]["id"] == finding_id
    assert findings[0]["confirmed_by_researcher"] is True


def test_evidence_redaction_integrity_and_report(tmp_path, monkeypatch):
    database, program = make_registered_database(tmp_path)
    monkeypatch.setenv("SCOPESTREAM_EVIDENCE_KEY", Fernet.generate_key().decode("ascii"))
    source = tmp_path / "request.txt"
    source.write_text("Authorization: Bearer super-secret-value\nPersonal=none", encoding="utf-8")

    metadata = EvidenceVault(database, tmp_path / "evidence").store(
        program.id,
        source,
        "authorized local test",
    )
    decrypted = EvidenceVault(database, tmp_path / "evidence").decrypt(metadata["id"])
    assert b"[REDACTED]" in decrypted
    assert b"super-secret-value" not in decrypted
    assert metadata["redaction_applied"] is True
    assert len(metadata["sha256"]) == 64

    repository = ResearchRepository(database)
    finding_id = repository.create_finding(
        program_id=program.id,
        asset_identifier="127.0.0.1",
        title="Test report",
        classification="CWE-200",
        description="Description",
        reproduction="Manual reproduction",
        impact="Impact",
        remediation="Remediation",
        suggested_severity="LOW",
        confirmed_by_researcher=False,
        evidence_ids=[metadata["id"]],
    )
    finding = next(
        item for item in repository.list_findings(program.id) if item["id"] == finding_id
    )
    report = ReportGenerator(database, tmp_path / "reports").generate(finding)
    report_path = Path(report["path"])
    markdown = report_path.read_text(encoding="utf-8")
    assert "# Test report" in markdown
    assert metadata["id"] in markdown
    assert len(report["sha256"]) == 64


def test_evidence_requires_encryption_key(tmp_path):
    database, program = make_registered_database(tmp_path)
    source = tmp_path / "request.txt"
    source.write_text("safe", encoding="utf-8")

    vault = EvidenceVault(database, tmp_path / "evidence")
    try:
        vault.store(program.id, source, "test")
    except ValueError as exc:
        assert "SCOPESTREAM_EVIDENCE_KEY" in str(exc)
    else:
        raise AssertionError("evidence storage must fail without an encryption key")
