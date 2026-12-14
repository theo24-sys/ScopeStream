# ScopeStream Security Remediation

Status: remediation implemented; independent deployment validation remains required.

## Finding 1 — DNS rebinding / destination bypass

Status: fixed in code and covered by adversarial tests.

Affected component:

- `src/scopestream/gateway.py`

Remediation:

- Every resolved address is normalized and policy-checked.
- IPv4-mapped IPv6 addresses are checked as their IPv4 destination.
- Unsigned, multicast, reserved, and link-local destinations are rejected.
- Private/loopback destinations follow the explicit network policy.
- A validated IP is pinned in `PinnedAsyncTransport`.
- HTTP requests rewrite the connection URL to the pinned IP.
- The original hostname remains in the HTTP `Host` header.
- HTTPS uses the original hostname as `sni_hostname`.
- TLS verification uses an SSL context with hostname and certificate-chain verification.
- Environment proxies are disabled for gateway-created connections.
- Redirect targets are resolved and pinned independently.
- The gateway task set is cancelled when the kill switch is tripped.

Verification tests:

- Pinned address and original Host/SNI use.
- Rejection of mixed allowed/prohibited DNS answers.
- Rejection of link-local cloud metadata addresses.
- No repeated resolver call after a pinned connection is created.
- Existing redirect-escape test.

Unresolved limitation:

- An externally supplied HTTPX client is wrapped by its underlying transport in the current implementation; production code should create gateway-owned transports and not accept arbitrary transports.

## Finding 2 — TLS verification disabled

Status: fixed for the default configuration.

Affected component:

- `src/scopestream/recon/workers.py`

Remediation:

- The default TLS context uses `ssl.CERT_REQUIRED`.
- Hostname checking is enabled by default.
- The original hostname is used for SNI.
- `allow_untrusted_tls=false` is the default network policy.
- `allow_untrusted_tls=true` is an explicit opt-in for controlled local training environments and disables verification only for that worker configuration.
- No automatic fallback is attempted.

Verification tests:

- Default context requires certificates and hostname verification.
- The opt-in training mode exposes disabled verification only when explicitly configured.

Remaining validation:

- Local valid-certificate, expired-certificate, mismatch-certificate, and self-signed-certificate integration tests require a controlled local CA/server and are not part of the current unit-only pass.

## Finding 3 — incomplete evidence redaction

Status: substantially remediated and covered by tests.

Affected component:

- `src/scopestream/evidence/storage.py`

Remediation:

- Nested JSON objects and arrays are parsed and recursively redacted.
- Sensitive JSON keys are replaced with `[REDACTED]`.
- Authorization and Proxy-Authorization headers are redacted.
- Cookie and Set-Cookie headers are redacted.
- Bearer and Basic authentication values are redacted.
- API keys, access/refresh/ID tokens, passwords, secrets, session identifiers, and credentials are detected.
- Sensitive URL query keys are redacted.
- Percent-encoded sensitive key names are normalized.
- Symbolic-link evidence sources and symbolic-link evidence roots are rejected.

Verification tests:

- Nested JSON credentials.
- Authorization, Basic, Bearer, Cookie, password, API key, and ordinary-value cases.
- Symbolic-link source rejection.

Remaining limitation:

- Redaction is defensive, not a perfect DLP system. Images, archives, binary formats, and unknown secret encodings cannot be guaranteed secret-free. Evidence decryption remains researcher-authorized access and is audited.

## Remaining release risks

- External or public-scope network operation remains intentionally excluded from the local-only network mode.
- The local scheduling implementation is bounded but does not execute jobs persistently.
- The Telegram adapter is networked and requires credentials at runtime.
- Backup confidentiality depends on operating-system and storage controls because SQLite backups are not encrypted.
- The independent audit and deployment gates remain incomplete.
