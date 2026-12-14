from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import re
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import unquote_plus

from cryptography.fernet import Fernet, InvalidToken

from ..db import Database
from ..repositories import utc_now

SENSITIVE_KEYS = {
    "authorization",
    "proxy_authorization",
    "cookie",
    "set_cookie",
    "password",
    "passwd",
    "secret",
    "client_secret",
    "api_key",
    "apikey",
    "access_token",
    "refresh_token",
    "id_token",
    "session",
    "sessionid",
    "session_id",
    "auth",
    "credential",
    "credentials",
}


def _sensitive_key(key: object) -> bool:
    decoded = unquote_plus(str(key)).lower()
    normalized = re.sub(r"[^a-z0-9]", "_", decoded).strip("_")
    return normalized in SENSITIVE_KEYS or any(
        marker in normalized
        for marker in ("password", "secret", "token", "apikey", "api_key", "session")
    )


def redact_json(text: str) -> tuple[str, bool]:
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        return text, False

    changed = False

    def walk(item: Any) -> Any:
        nonlocal changed
        if isinstance(item, dict):
            redacted: dict[str, Any] = {}
            for key, value in item.items():
                if _sensitive_key(key):
                    changed = True
                    redacted[str(key)] = "[REDACTED]"
                else:
                    redacted[str(key)] = walk(value)
            return redacted
        if isinstance(item, list):
            return [walk(value) for value in item]
        return item

    redacted = walk(value)
    if redacted != value:
        changed = True
    if not changed:
        return text, False
    return json.dumps(redacted, ensure_ascii=False, sort_keys=True), True


def redact_text(text: str) -> tuple[str, bool]:
    changed = False

    def replace(match: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        prefix = match.group(1)
        return f"{prefix}[REDACTED]"

    text = re.sub(
        r"(?im)^(\s*(?:authorization|proxy-authorization)\s*:\s*)[^\r\n]+",
        replace,
        text,
    )
    text = re.sub(
        r"(?im)^(\s*(?:cookie|set-cookie)\s*:\s*)[^\r\n]+",
        replace,
        text,
    )
    def redact_scheme(match: re.Match[str]) -> str:
        nonlocal changed
        changed = True
        scheme = match.group(1)
        return f"{scheme} [REDACTED]"

    text = re.sub(
        r"(?i)\b(Bearer)\s+[A-Za-z0-9._~+/=-]+",
        redact_scheme,
        text,
    )
    text = re.sub(
        r"(?i)\b(Basic)\s+[A-Za-z0-9+/=%]+={0,2}",
        redact_scheme,
        text,
    )

    key_value_pattern = re.compile(
        r"(?i)([\"']?(?:password|passwd|secret|client_secret|api_key|apikey|"
        r"access_token|refresh_token|id_token|session_id|sessionid|token)"
        r"[\"']?\s*[:=]\s*)([\"']?[^\s,\"';}&]+)",
    )
    text = key_value_pattern.sub(replace, text)

    query_pattern = re.compile(
        r"([?&])([^=&\s]+)=([^&\s]+)",
        re.IGNORECASE,
    )

    def redact_query(match: re.Match[str]) -> str:
        nonlocal changed
        separator, key, _value = match.groups()
        if _sensitive_key(key):
            changed = True
            return f"{separator}{key}=[REDACTED]"
        return match.group(0)

    text = query_pattern.sub(redact_query, text)
    return text, changed


class EvidenceError(ValueError):
    pass


class EvidenceVault:
    def __init__(self, database: Database, root: str | Path) -> None:
        self.database = database
        self.root = Path(root)
        if self.root.is_symlink():
            raise EvidenceError("evidence root must not be a symbolic link")
        self.root.mkdir(parents=True, exist_ok=True)

    def _fernet(self) -> Fernet:
        key = os.environ.get("SCOPESTREAM_EVIDENCE_KEY")
        if not key:
            raise EvidenceError(
                "SCOPESTREAM_EVIDENCE_KEY is required to store evidence"
            )
        try:
            return Fernet(key.encode("ascii"))
        except (ValueError, UnicodeEncodeError) as exc:
            raise EvidenceError("SCOPESTREAM_EVIDENCE_KEY is not valid Fernet key") from exc

    def store(
        self,
        program_id: str,
        source: str | Path,
        provenance: str,
        finding_id: str | None = None,
    ) -> dict[str, Any]:
        source_path = Path(source)
        if not source_path.is_file():
            raise EvidenceError(f"evidence source not found: {source_path}")
        if source_path.is_symlink():
            raise EvidenceError("symbolic-link evidence sources are not allowed")
        if source_path.stat().st_size > 25 * 1024 * 1024:
            raise EvidenceError("evidence file exceeds 25 MiB limit")

        raw = source_path.read_bytes()
        sha256 = hashlib.sha256(raw).hexdigest()
        evidence_id = str(uuid.uuid4())
        stored_path = self.root / f"{evidence_id}.enc"

        redaction_applied = False
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            payload = raw
        else:
            redacted_json, json_changed = redact_json(text)
            if json_changed:
                text = redacted_json
                redaction_applied = True
            else:
                redacted_text, text_changed = redact_text(text)
                text = redacted_text
                redaction_applied = text_changed
            payload = text.encode("utf-8")

        encrypted = self._fernet().encrypt(payload)
        stored_path.write_bytes(encrypted)
        os.chmod(stored_path, 0o600)
        media_type = mimetypes.guess_type(source_path.name)[0] or "application/octet-stream"

        with self.database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO evidence(
                    id, program_id, finding_id, original_name, stored_path,
                    sha256, media_type, provenance, redaction_applied, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    program_id,
                    finding_id,
                    source_path.name,
                    str(stored_path),
                    sha256,
                    media_type,
                    provenance,
                    int(redaction_applied),
                    utc_now(),
                ),
            )
            connection.execute(
                """
                INSERT INTO audit_log(
                    occurred_at, program_id, action, target, outcome, metadata_json
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    utc_now(),
                    program_id,
                    "evidence_store",
                    evidence_id,
                    "success",
                    json.dumps({"redaction_applied": redaction_applied}, sort_keys=True),
                ),
            )
        return {
            "id": evidence_id,
            "sha256": sha256,
            "redaction_applied": redaction_applied,
            "stored_path": str(stored_path),
        }

    def decrypt(self, evidence_id: str) -> bytes:
        with self.database.connect() as connection:
            row = connection.execute(
                "SELECT id, program_id, stored_path FROM evidence WHERE id = ?",
                (evidence_id,),
            ).fetchone()
        if row is None:
            raise EvidenceError("evidence not found")
        stored_path = Path(row["stored_path"])
        if not stored_path.is_file():
            raise EvidenceError("evidence file is missing")
        try:
            decrypted = self._fernet().decrypt(stored_path.read_bytes())
        except InvalidToken as exc:
            raise EvidenceError("evidence could not be decrypted") from exc

        with self.database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO audit_log(
                    occurred_at, program_id, action, target, outcome, metadata_json
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    utc_now(),
                    row["program_id"],
                    "evidence_access",
                    evidence_id,
                    "success",
                    "{}",
                ),
            )
        return decrypted
