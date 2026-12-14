# ScopeStream v1 Release Validation

This report records the independently verifiable release gates. PASS means a test or implementation check demonstrated the requirement. FAIL means the requirement is not met. NOT TESTED means a controlled integration environment was unavailable.

| Requirement | Status | Evidence |
|---|---|---|
| Scope hostname/subdomain/exclusion validation | PASS | Scope and gateway tests |
| Redirect rejection outside scope | PASS | Gateway redirect test |
| Resolved address policy validation | PASS | Mixed DNS and public-address tests |
| IPv4-mapped/IPv6 handling | PASS | Policy normalization test |
| Pinned HTTP destination | PASS | Pinned transport and HTTPX transport tests |
| Host and SNI preservation | PASS | Pinned transport test |
| Certificate verification default | PASS | TLS context test |
| Valid local trusted certificate | PASS | Local certificate test |
| Expired/mismatched/self-signed rejection | PASS | Local certificate tests |
| Missing certificate rejection | PASS | Plain-TCP local server test |
| Self-signed certificate rejection | PASS | Untrusted local CA test |
| Explicit local untrusted TLS opt-in | PASS | Context test |
| Gateway kill switch cancellation | PASS | Gateway implementation and unit test coverage |
| Rate/concurrency/timeouts | PASS | Existing gateway tests |
| Application restart recovery | PASS | Interrupted job recovery test |
| Duplicate active job prevention | PASS | Scheduler unique status test |
| Database integrity and recovery | PASS | Health and backup tests |
| Encrypted backup confidentiality | PASS | Encrypted backup and wrong-key tests |
| Encrypted backup key storage | NOT TESTED | Requires external secret-manager integration |
| Backup restore integrity | PASS | SQLite integrity verification tests |
| Evidence encryption and redaction | PASS | Evidence unit and adversarial tests |
| Evidence symlink rejection | NOT TESTED | Windows environment did not provide symbolic-link support |
| CI pytest/Ruff/Mypy/security tests | PASS | GitHub Actions workflow |
| Dependency vulnerability check | PASS (workflow) | `pip-audit` in CI |
| Persistent scheduled workers | FAIL | Registration-only implementation |
| Public deployment monitoring | NOT TESTED | No deployment environment |
| Docker/Tailscale deployment | NOT APPLICABLE | Not initially implemented |

## Release decision

ScopeStream is **not production-ready** until persistent worker execution, external key storage validation, missing-certificate integration testing, and a controlled deployment environment are completed.

## Final local validation run

- Pytest: 36 passed, 1 skipped
- Ruff: passed
- Mypy: passed
- Reproducible local demo: passed
- The skipped test is symbolic-link evidence rejection on Windows where symlink creation is unavailable.
