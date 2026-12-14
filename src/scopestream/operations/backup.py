from __future__ import annotations

import hashlib
import os
import shutil
import sqlite3
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from ..db import Database


class BackupError(ValueError):
    pass


class BackupManager:
    def __init__(self, database: Database) -> None:
        self.database = database

    def create(self, destination: str | Path) -> dict[str, str]:
        source = Path(self.database.path)
        target = Path(destination)
        if not source.is_file():
            raise BackupError(f"database not found: {source}")
        target.parent.mkdir(parents=True, exist_ok=True)

        target_tmp = target.with_suffix(target.suffix + ".tmp")
        source_connection = sqlite3.connect(source)
        destination_connection = sqlite3.connect(target_tmp)
        try:
            source_connection.backup(destination_connection)
        finally:
            source_connection.close()
            destination_connection.close()

        check_connection = sqlite3.connect(target_tmp)
        try:
            integrity = check_connection.execute("PRAGMA integrity_check").fetchone()
        finally:
            check_connection.close()
        if integrity is None or integrity[0] != "ok":
            target_tmp.unlink(missing_ok=True)
            raise BackupError("backup failed SQLite integrity check")
        target_tmp.replace(target)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
        return {"path": str(target), "sha256": digest}

    def create_encrypted(self, destination: str | Path) -> dict[str, str]:
        key = os.environ.get("SCOPESTREAM_BACKUP_KEY")
        if not key:
            raise BackupError("SCOPESTREAM_BACKUP_KEY is required")
        try:
            fernet = Fernet(key.encode("ascii"))
        except (ValueError, UnicodeEncodeError) as exc:
            raise BackupError("SCOPESTREAM_BACKUP_KEY is not valid") from exc

        plain_destination = Path(destination).with_suffix(".plain.tmp")
        try:
            self.create(plain_destination)
            encrypted = fernet.encrypt(plain_destination.read_bytes())
        finally:
            plain_destination.unlink(missing_ok=True)

        target = Path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(encrypted)
        os.chmod(target, 0o600)
        digest = hashlib.sha256(encrypted).hexdigest()
        return {"path": str(target), "sha256": digest}

    def restore(self, backup: str | Path, destination: str | Path) -> dict[str, str]:
        backup_path = Path(backup)
        target = Path(destination)
        if not backup_path.is_file():
            raise BackupError(f"backup not found: {backup_path}")
        connection = sqlite3.connect(backup_path)
        try:
            integrity = connection.execute("PRAGMA integrity_check").fetchone()
        finally:
            connection.close()
        if integrity is None or integrity[0] != "ok":
            raise BackupError("backup failed SQLite integrity check")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(backup_path, target)
        return {"path": str(target), "sha256": hashlib.sha256(target.read_bytes()).hexdigest()}

    def restore_encrypted(self, backup: str | Path, destination: str | Path) -> dict[str, str]:
        key = os.environ.get("SCOPESTREAM_BACKUP_KEY")
        if not key:
            raise BackupError("SCOPESTREAM_BACKUP_KEY is required")
        try:
            fernet = Fernet(key.encode("ascii"))
        except (ValueError, UnicodeEncodeError) as exc:
            raise BackupError("SCOPESTREAM_BACKUP_KEY is not valid") from exc

        backup_path = Path(backup)
        if not backup_path.is_file():
            raise BackupError(f"encrypted backup not found: {backup_path}")
        try:
            plain = fernet.decrypt(backup_path.read_bytes())
        except InvalidToken as exc:
            raise BackupError("encrypted backup cannot be decrypted") from exc

        target = Path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        target_tmp = target.with_suffix(target.suffix + ".decrypt.tmp")
        target_tmp.write_bytes(plain)
        integrity_connection = sqlite3.connect(target_tmp)
        try:
            integrity = integrity_connection.execute("PRAGMA integrity_check").fetchone()
        finally:
            integrity_connection.close()
        if integrity is None or integrity[0] != "ok":
            target_tmp.unlink(missing_ok=True)
            raise BackupError("decrypted backup failed integrity check")
        target_tmp.replace(target)
        return {"path": str(target), "sha256": hashlib.sha256(target.read_bytes()).hexdigest()}
