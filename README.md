# ScopeStream

ScopeStream is a production-minded, modular platform for authorized attack-surface monitoring and bug-bounty research.

## Phase 1

Phase 1 provides:

- Pydantic configuration and YAML program scope definitions
- Fail-closed hostname and URL scope validation
- A centralized HTTPX request gateway
- DNS resolution and network-policy validation
- Redirect validation
- Rate limits, concurrency limits, and request timeouts
- SQLite persistence with append-only observations
- Typer CLI commands
- Local-only example configuration

## Phase 2

Phase 2 provides local-only passive reconnaissance workers:

- HTTP metadata collection and SHA-256 content hashing
- DNS resolution through the scope gateway
- TLS certificate metadata collection
- Header allowlisting and sensitive-header redaction
- Technology identification from safe headers and HTML metadata
- Append-only normalized recon observations
- `scopestream recon http`, `recon dns`, and `recon tls` CLI commands

## Phases 3 and 4

The event and application-surface modules provide:

- Append-only typed event storage
- Idempotent event processing
- HTTP status and technology change detection
- TLS certificate change detection
- JavaScript discovery and SHA-256 hash-change detection
- HTML link, form, script, and iframe discovery
- Endpoint and parameter discovery
- Sensitive parameter-name classification with values redacted
- `scopestream events process`, `events list`, and `recon javascript` CLI commands

## Phases 5 and 6

The research workflow provides:

- Coverage ledger statuses and endpoint/test-class tracking
- Playbook storage
- Researcher-confirmed findings with explainable CVSS fields
- Evidence encryption at rest using an environment-supplied Fernet key
- SHA-256 evidence and report integrity hashes
- Sensitive-text redaction and evidence access audit events
- Markdown report generation
- `scopestream research ledger`, `coverage`, `finding`, `findings`, `evidence`, and `report` commands

## Phases 7 and 8

The operational phase provides:

- Program analytics derived from observations, events, ledger entries, and findings
- Local JSON disclosure import without public-network access
- SQLite health and foreign-key checks
- Integrity-verified SQLite backups and restores
- Explicit minimum-interval local job registration
- Telegram notification support using environment credentials
- `scopestream analytics`, `disclosures-import`, `health`, `backup`, `restore`, and `notify` commands

## Requirements

- Python 3.11 or later

## Install

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

## CLI

Validate a program:

```powershell
scopestream program validate config\examples\local-program.yaml
```

Register a program:

```powershell
scopestream program register config\examples\local-program.yaml
```

Make an authorized local request:

```powershell
scopestream --database scopestream.db request http://127.0.0.1:8000/status --program local-training
```

Append and list observations:

```powershell
scopestream observation add --program local-training --asset 127.0.0.1 --type HTTP_STATUS --source manual --status SUCCESS --data '{"status":200}'
scopestream observation list --program local-training
```

## Scope rule format

Program scope is defined in YAML. `authorized` must be `true`, and `scope.include` must contain at least one target.

```yaml
id: local-training
name: Local Authorized Training Environment
authorized: true
scope:
  include:
    - 127.0.0.1
    - localhost
  exclude: []
network_policy:
  mode: local_only
  allowed_ports: [3000, 8000, 8080]
  deny_private_networks: false
  max_requests_per_second: 2
  max_concurrency: 2
  request_timeout_seconds: 10
active_checks_enabled: false
```

The local-only example is non-public and must not be changed to authorize external targets.
