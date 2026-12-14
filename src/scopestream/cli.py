from __future__ import annotations

import asyncio
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal

import httpx
import typer

from .analytics.metrics import AnalyticsRepository, LocalDisclosureImporter
from .config import load_program_config
from .db import Database
from .evidence.storage import EvidenceError, EvidenceVault
from .gateway import GatewayDeniedError, RequestGateway
from .intelligence.events import EventEngine
from .notifications.telegram import TelegramNotifier
from .operations.backup import BackupError, BackupManager
from .operations.health import HealthChecker
from .recon.javascript import JavaScriptWorker
from .recon.workers import DnsWorker, HttpWorker, TlsWorker
from .reporting.generator import ReportGenerator
from .repositories import AuditRepository, ObservationRepository, ProgramRepository
from .research.models import Finding, LedgerStatus
from .research.repositories import ResearchRepository
from .scope import ScopeDeniedError

app = typer.Typer(help="ScopeStream authorized security intelligence platform")
program_app = typer.Typer(help="Manage authorized programs")
observation_app = typer.Typer(help="Manage observations")
app.add_typer(program_app, name="program")
app.add_typer(observation_app, name="observation")
recon_app = typer.Typer(help="Authorized passive reconnaissance")
app.add_typer(recon_app, name="recon")
event_app = typer.Typer(help="Change detection events")
app.add_typer(event_app, name="events")
research_app = typer.Typer(help="Research ledger, playbooks, and findings")
app.add_typer(research_app, name="research")


@app.callback()
def main(
    database: Path = typer.Option(
        Path("scopestream.db"),
        "--database",
        help="SQLite database path",
    ),
) -> None:
    pass


@program_app.command("register")
def register_program(
    ctx: typer.Context,
    config: Path = typer.Argument(..., help="YAML program scope configuration"),
) -> None:
    try:
        program = load_program_config(config)
    except (TypeError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc

    database_path = ctx.find_root().params.get("database", Path("scopestream.db"))
    database = Database(database_path)
    database.migrate()
    ProgramRepository(database).register(program)
    AuditRepository(database).record(
        action="program_register",
        outcome="success",
        program_id=program.id,
        metadata={"name": program.name},
    )
    typer.echo(json.dumps({"id": program.id, "status": "registered"}, sort_keys=True))


@program_app.command("validate")
def validate_program(
    config: Path = typer.Argument(..., help="YAML program scope configuration"),
) -> None:
    try:
        program = load_program_config(config)
    except (TypeError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(f"{program.id}: valid and explicitly authorized")


@app.command("request")
def request_url(
    ctx: typer.Context,
    url: str = typer.Argument(..., help="Authorized HTTP or HTTPS URL"),
    program_id: str = typer.Option(..., "--program", help="Registered program identifier"),
) -> None:
    database_path = ctx.find_root().params.get("database", Path("scopestream.db"))
    database = Database(database_path)
    database.migrate()
    record = ProgramRepository(database).get(program_id)
    if record is None:
        raise typer.BadParameter(f"unknown program: {program_id}")

    from .config import ProgramConfig

    try:
        program = ProgramConfig.model_validate(record["config"])
        gateway = RequestGateway(program, AuditRepository(database))
        response = asyncio.run(gateway.get(url))
    except (ScopeDeniedError, GatewayDeniedError, TypeError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc

    typer.echo(json.dumps({
        "status_code": response.status_code,
        "url": str(response.url),
        "bytes": len(response.content),
    }, sort_keys=True))


@recon_app.command("http")
def recon_http(
    ctx: typer.Context,
    url: str = typer.Argument(..., help="Authorized HTTP or HTTPS URL"),
    program_id: str = typer.Option(..., "--program", help="Registered program identifier"),
) -> None:
    database_path = ctx.find_root().params.get("database", Path("scopestream.db"))
    database = Database(database_path)
    database.migrate()
    record = ProgramRepository(database).get(program_id)
    if record is None:
        raise typer.BadParameter(f"unknown program: {program_id}")
    from .config import ProgramConfig

    program = ProgramConfig.model_validate(record["config"])
    gateway = RequestGateway(program, AuditRepository(database))
    worker = HttpWorker(gateway, ObservationRepository(database))
    try:
        result = asyncio.run(worker.collect(url))
    except (ScopeDeniedError, GatewayDeniedError, httpx.HTTPError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    finally:
        asyncio.run(gateway.close())
    typer.echo(result.model_dump_json())


@recon_app.command("dns")
def recon_dns(
    ctx: typer.Context,
    hostname: str = typer.Argument(..., help="Authorized hostname"),
    program_id: str = typer.Option(..., "--program", help="Registered program identifier"),
) -> None:
    database_path = ctx.find_root().params.get("database", Path("scopestream.db"))
    database = Database(database_path)
    database.migrate()
    record = ProgramRepository(database).get(program_id)
    if record is None:
        raise typer.BadParameter(f"unknown program: {program_id}")
    from .config import ProgramConfig

    program = ProgramConfig.model_validate(record["config"])
    gateway = RequestGateway(program, AuditRepository(database))
    try:
        result = DnsWorker(gateway, ObservationRepository(database)).collect(hostname)
    except (ScopeDeniedError, GatewayDeniedError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(result.model_dump_json())


@recon_app.command("tls")
def recon_tls(
    ctx: typer.Context,
    url: str = typer.Argument(..., help="Authorized HTTPS URL"),
    program_id: str = typer.Option(..., "--program", help="Registered program identifier"),
) -> None:
    database_path = ctx.find_root().params.get("database", Path("scopestream.db"))
    database = Database(database_path)
    database.migrate()
    record = ProgramRepository(database).get(program_id)
    if record is None:
        raise typer.BadParameter(f"unknown program: {program_id}")
    from .config import ProgramConfig

    program = ProgramConfig.model_validate(record["config"])
    gateway = RequestGateway(program, AuditRepository(database))
    try:
        result = TlsWorker(gateway, ObservationRepository(database)).collect(url)
    except (ScopeDeniedError, GatewayDeniedError, OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(result.model_dump_json())


@recon_app.command("javascript")
def recon_javascript(
    ctx: typer.Context,
    url: str = typer.Argument(..., help="Authorized page URL"),
    program_id: str = typer.Option(..., "--program", help="Registered program identifier"),
) -> None:
    database_path = ctx.find_root().params.get("database", Path("scopestream.db"))
    database = Database(database_path)
    database.migrate()
    record = ProgramRepository(database).get(program_id)
    if record is None:
        raise typer.BadParameter(f"unknown program: {program_id}")
    from .config import ProgramConfig

    program = ProgramConfig.model_validate(record["config"])
    gateway = RequestGateway(program, AuditRepository(database))
    worker = JavaScriptWorker(gateway, ObservationRepository(database))
    try:
        results = asyncio.run(worker.collect_page(url))
    except (ScopeDeniedError, GatewayDeniedError, httpx.HTTPError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    finally:
        asyncio.run(gateway.close())
    typer.echo(json.dumps(results, sort_keys=True))


@event_app.command("process")
def process_events(
    ctx: typer.Context,
    program_id: str = typer.Option(..., "--program", help="Registered program identifier"),
) -> None:
    database_path = ctx.find_root().params.get("database", Path("scopestream.db"))
    database = Database(database_path)
    database.migrate()
    observations = ObservationRepository(database).list_for_program(program_id)
    event_ids = EventEngine(database).process(observations)
    typer.echo(json.dumps({"processed": len(observations), "events": len(event_ids)}, sort_keys=True))


@event_app.command("list")
def list_events(
    ctx: typer.Context,
    program_id: str = typer.Option(..., "--program", help="Registered program identifier"),
) -> None:
    database_path = ctx.find_root().params.get("database", Path("scopestream.db"))
    database = Database(database_path)
    database.migrate()
    from .intelligence.events import EventRepository

    for event in EventRepository(database).list_for_program(program_id):
        typer.echo(json.dumps(event, sort_keys=True))


@research_app.command("ledger")
def update_ledger(
    ctx: typer.Context,
    program_id: str = typer.Option(..., "--program"),
    asset: str = typer.Option(..., "--asset"),
    test_class: str = typer.Option(..., "--test-class"),
    status: LedgerStatus = typer.Option(..., "--status"),
    endpoint: str | None = typer.Option(None, "--endpoint"),
    notes: str = typer.Option("", "--notes"),
) -> None:
    database = Database(ctx.find_root().params.get("database", Path("scopestream.db")))
    database.migrate()
    entry_id = ResearchRepository(database).upsert_ledger(
        program_id,
        asset,
        test_class,
        status.value,
        endpoint,
        notes,
    )
    typer.echo(entry_id)


@research_app.command("coverage")
def coverage(
    ctx: typer.Context,
    program_id: str = typer.Option(..., "--program"),
) -> None:
    database = Database(ctx.find_root().params.get("database", Path("scopestream.db")))
    database.migrate()
    for entry in ResearchRepository(database).list_ledger(program_id):
        typer.echo(json.dumps(entry, sort_keys=True))


@research_app.command("playbook")
def add_playbook(
    ctx: typer.Context,
    name: str = typer.Option(..., "--name"),
    test_class: str = typer.Option(..., "--test-class"),
    steps: str = typer.Option(..., "--steps"),
) -> None:
    database = Database(ctx.find_root().params.get("database", Path("scopestream.db")))
    database.migrate()
    step_list = [step.strip() for step in steps.split("|") if step.strip()]
    if not step_list:
        raise typer.BadParameter("playbook must contain at least one step")
    playbook_id = ResearchRepository(database).create_playbook(name, test_class, step_list)
    typer.echo(playbook_id)


@research_app.command("playbooks")
def list_playbooks(ctx: typer.Context) -> None:
    database = Database(ctx.find_root().params.get("database", Path("scopestream.db")))
    database.migrate()
    for playbook in ResearchRepository(database).list_playbooks():
        typer.echo(json.dumps(playbook, sort_keys=True))


@research_app.command("finding")
def add_finding(
    ctx: typer.Context,
    program_id: str = typer.Option(..., "--program"),
    asset: str = typer.Option(..., "--asset"),
    title: str = typer.Option(..., "--title"),
    classification: str = typer.Option(..., "--classification"),
    description: str = typer.Option(..., "--description"),
    reproduction: str = typer.Option(..., "--reproduction"),
    impact: str = typer.Option(..., "--impact"),
    remediation: str = typer.Option(..., "--remediation"),
    severity: Literal["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"] = typer.Option(
        "MEDIUM",
        "--severity",
    ),
    confirmed: bool = typer.Option(False, "--confirmed"),
    cvss_score: float | None = typer.Option(None, "--cvss-score"),
    cvss_vector: str | None = typer.Option(None, "--cvss-vector"),
    evidence_ids: str = typer.Option("", "--evidence"),
) -> None:
    database = Database(ctx.find_root().params.get("database", Path("scopestream.db")))
    database.migrate()
    evidence_list = [item.strip() for item in evidence_ids.split(",") if item.strip()]
    finding_id = str(uuid.uuid4())
    try:
        Finding(
            id=finding_id,
            program_id=program_id,
            asset_identifier=asset,
            title=title,
            classification=classification,
            description=description,
            reproduction=reproduction,
            impact=impact,
            remediation=remediation,
            suggested_severity=severity,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            confirmed_by_researcher=confirmed,
            evidence_ids=evidence_list,
            created_at=datetime.now(UTC).isoformat(),
        )
    except (TypeError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc

    finding_id = ResearchRepository(database).create_finding(
        program_id,
        asset,
        title,
        classification,
        description,
        reproduction,
        impact,
        remediation,
        severity,
        confirmed,
        cvss_score,
        cvss_vector,
        evidence_list,
    )
    typer.echo(finding_id)


@research_app.command("findings")
def list_findings(
    ctx: typer.Context,
    program_id: str = typer.Option(..., "--program"),
) -> None:
    database = Database(ctx.find_root().params.get("database", Path("scopestream.db")))
    database.migrate()
    for finding in ResearchRepository(database).list_findings(program_id):
        typer.echo(json.dumps(finding, sort_keys=True))


@research_app.command("evidence")
def store_evidence(
    ctx: typer.Context,
    source: Path = typer.Argument(...),
    program_id: str = typer.Option(..., "--program"),
    provenance: str = typer.Option("manual", "--provenance"),
    finding_id: str | None = typer.Option(None, "--finding"),
) -> None:
    database = Database(ctx.find_root().params.get("database", Path("scopestream.db")))
    database.migrate()
    try:
        metadata = EvidenceVault(database, "data/evidence").store(
            program_id,
            source,
            provenance,
            finding_id,
        )
    except EvidenceError as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(metadata, sort_keys=True))


@research_app.command("report")
def generate_report(
    ctx: typer.Context,
    finding_id: str = typer.Argument(...),
    program_id: str = typer.Option(..., "--program"),
) -> None:
    database = Database(ctx.find_root().params.get("database", Path("scopestream.db")))
    database.migrate()
    findings = ResearchRepository(database).list_findings(program_id)
    finding = next((item for item in findings if item["id"] == finding_id), None)
    if finding is None:
        raise typer.BadParameter(f"unknown finding: {finding_id}")
    result = ReportGenerator(database, "data/reports").generate(finding)
    typer.echo(json.dumps(result, sort_keys=True))


@app.command("analytics")
def analytics(
    program_id: str = typer.Option(..., "--program"),
    database: Path = typer.Option(Path("scopestream.db"), "--database"),
) -> None:
    db = Database(database)
    db.migrate()
    typer.echo(
        json.dumps(
            AnalyticsRepository(db).summary(program_id),
            sort_keys=True,
        )
    )


@app.command("disclosures-import")
def import_disclosures(
    source: Path = typer.Argument(...),
    program_id: str = typer.Option(..., "--program"),
    database: Path = typer.Option(Path("scopestream.db"), "--database"),
) -> None:
    db = Database(database)
    db.migrate()
    try:
        count = LocalDisclosureImporter(db).import_json(source, program_id)
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps({"imported": count}, sort_keys=True))


@app.command("health")
def health(database: Path = typer.Option(Path("scopestream.db"), "--database")) -> None:
    db = Database(database)
    db.migrate()
    typer.echo(json.dumps(HealthChecker(db).check(), sort_keys=True))


@app.command("backup")
def backup(
    destination: Path = typer.Argument(...),
    database: Path = typer.Option(Path("scopestream.db"), "--database"),
    encrypted: bool = typer.Option(False, "--encrypted"),
) -> None:
    db = Database(database)
    db.migrate()
    try:
        result = (
            BackupManager(db).create_encrypted(destination)
            if encrypted
            else BackupManager(db).create(destination)
        )
    except BackupError as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(result, sort_keys=True))


@app.command("restore")
def restore(
    backup_path: Path = typer.Argument(...),
    destination: Path = typer.Argument(...),
    encrypted: bool = typer.Option(False, "--encrypted"),
) -> None:
    try:
        manager = BackupManager(Database(destination))
        result = (
            manager.restore_encrypted(backup_path, destination)
            if encrypted
            else manager.restore(backup_path, destination)
        )
    except BackupError as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps(result, sort_keys=True))


@app.command("notify")
def notify(message: str = typer.Argument(...)) -> None:
    try:
        sent = asyncio.run(TelegramNotifier().send(message))
    except (httpx.HTTPError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    typer.echo(json.dumps({"sent": sent}, sort_keys=True))


@observation_app.command("add")
def add_observation(
    ctx: typer.Context,
    program_id: str = typer.Option(..., "--program"),
    asset: str = typer.Option(..., "--asset"),
    observation_type: str = typer.Option(..., "--type"),
    source: str = typer.Option(..., "--source"),
    status: str = typer.Option("SUCCESS", "--status"),
    normalized_json: str = typer.Option("{}", "--data"),
) -> None:
    database_path = ctx.find_root().params.get("database", Path("scopestream.db"))
    database = Database(database_path)
    database.migrate()
    try:
        normalized = json.loads(normalized_json)
        if not isinstance(normalized, dict):
            raise TypeError("normalized data must be a JSON object")
    except (json.JSONDecodeError, TypeError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc

    observation_id = ObservationRepository(database).append(
        program_id,
        asset,
        observation_type,
        source,
        status,
        normalized,
    )
    typer.echo(observation_id)


@observation_app.command("list")
def list_observations(
    ctx: typer.Context,
    program_id: str = typer.Option(..., "--program"),
) -> None:
    database_path = ctx.find_root().params.get("database", Path("scopestream.db"))
    database = Database(database_path)
    database.migrate()
    rows = ObservationRepository(database).list_for_program(program_id)
    for row in rows:
        typer.echo(json.dumps(row, sort_keys=True))
