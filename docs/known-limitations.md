# ScopeStream Known Limitations

## Release-blocking limitations

- Persistent scheduled job execution is not implemented. `LocalScheduler` registers bounded jobs and recovers interrupted `RUNNING` records, but it does not provide a durable worker loop.
- Public-internet scope modes are not implemented. The program policy remains local-only.
- Backup encryption is available through `SCOPESTREAM_BACKUP_KEY`, but automated key rotation and external secret-manager integration are not implemented.
- Evidence redaction is defensive and is not a complete DLP system. Binary and unknown formats can remain unverified.

## Operational limitations

- Telegram delivery is optional and no retry queue is implemented.
- The scheduler has no distributed locking or duplicate leader prevention.
- Graceful application shutdown must cancel gateway tasks through `trip_kill_switch()` in the embedding process.
- SQLite is not an encrypted database. Evidence and backups require separate encryption controls.
- Database backups are confidential only when encrypted and stored securely.
- Backup restore does not enforce application/user ownership on the restored file.

## Network limitations

- Hostname pinning is implemented for HTTPX gateway-created connections, but arbitrary externally supplied transports are test-only compatibility paths and must not be used in production.
- CNAME ambiguity is not separately modeled.
- The local-only policy rejects public addresses, but a future public policy would require a separate reviewed threat model.
- Local TLS opt-in requires `allow_untrusted_tls=true`; this setting must be limited to controlled training environments.

## Not implemented

- Persistent APScheduler deployment
- Docker deployment
- Tailscale provisioning
- Public disclosure ingestion from public network sources
- Local LLM integration
- Production monitoring and alerting
