# ScopeStream Security Architecture

## Phase 2 reconnaissance

Reconnaissance workers do not create HTTPX or DNS requests directly. `HttpWorker` uses `RequestGateway.get()`, while DNS and TLS workers use gateway resolution and port validation.

TLS metadata is collected to the resolved IP address returned by gateway validation rather than to a separate DNS lookup. Public or denied addresses are rejected before a connection is attempted.

Reconnaissance observations are append-only and contain UTC timestamps, normalized JSON, source labels, collection status, and SHA-256 content hashes where applicable.

HTTP collection stores an allowlist of metadata headers. Sensitive headers such as cookies and authorization fields are replaced by `[REDACTED]`. HTML bodies are hashed but are not classified as evidence until a separate evidence workflow exists.

## Phases 3 and 4 event and application-surface intelligence

Event processing derives change records from append-only observations. Event records are themselves append-only and can be reproduced from their source observation identifiers.

JavaScript collection follows only script, link, form, and iframe targets that pass URL and scope validation. Script and page contents are hashed for change detection. Parameter values are not retained; only parameter names and sensitive-name classifications are stored.

Endpoint and parameter event generation does not confirm vulnerabilities and does not perform automated exploitation or active testing.

## Phases 5 and 6 research evidence and reporting

Evidence is stored outside the SQLite database in encrypted files. Storage requires `SCOPESTREAM_EVIDENCE_KEY`, a valid Fernet key, and rejects files larger than 25 MiB. Text evidence is redacted for bearer tokens and common credential fields before encryption.

Every evidence store and access operation creates an audit record. Evidence integrity is tracked with a SHA-256 hash of the original source. A finding is never marked confirmed automatically; confirmation is a separate researcher-controlled field.

Markdown reports include affected asset, classification, researcher reproduction steps, impact, evidence references, suggested severity, and CVSS vector information. Report and evidence integrity hashes are stored in SQLite.

## Phases 7 and 8 analytics and operations

Analytics are derived from stored records and do not infer vulnerability confirmations. Local disclosure imports accept only explicitly supplied JSON files and never perform public-network discovery.

Telegram notifications use `TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` environment variables and contain no embedded credentials.

Backups use SQLite's backup API and verify integrity before replacement or restore. Health checks report SQLite integrity and foreign-key violations. Scheduled work is registered with a minimum 60-second interval and must remain inside the same authorization and scope controls.

## Scope enforcement

All network operations must pass through `RequestGateway`. The gateway loads the registered `ProgramConfig`, validates the URL scheme, hostname, port, and inclusion/exclusion rules, and resolves the target before connecting.

The system fails closed. Missing authorization, ambiguous scope, invalid YAML, unknown host resolution, unsafe resolved addresses, or rejected redirects stop the operation.

## Network restrictions

Phase 1 supports a `local_only` network mode. The example program authorizes loopback and private local targets but never grants public-internet reconnaissance.

The gateway:

- Rejects unsupported URL schemes
- Rejects ports outside the program allowlist
- Rejects excluded and out-of-scope hosts
- Validates every resolved IP address
- Rejects unspecified, multicast, reserved, and public addresses in local-only mode
- Revalidates redirect targets
- Uses manual redirect handling rather than HTTPX automatic redirects
- Enforces a request timeout and concurrency semaphore
- Applies a sliding request-rate limit
- Supports a process-local kill switch

DNS rebinding remains a system-level risk for hostname targets. Phase 1 therefore limits the example to IP literals and requires future transport work to pin resolved addresses if hostname-based scopes are enabled.

## Append-only observations

Observations are inserted into SQLite and are never updated or deleted by repositories. Assets are identified deterministically by program and asset identifier. Historical observations include UTC timestamps, source, status, normalized JSON, and optional content hash.

## Audit trail

Program registration and gateway decisions are recorded in `audit_log`, including outcome and redacted request metadata.

## Evidence and secrets

Phase 1 does not expose evidence-writing or active-check functionality. Secrets must not be placed in YAML, logs, normalized observation data, or source code. Environment variables should be used for future credentials.

## Kill switch

`RequestGateway.trip_kill_switch()` immediately denies new gateway requests. Production workers must expose this in a persistent process or service control mechanism before active deployment.
