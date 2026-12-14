# ScopeStream Installation

## Supported platform

- Python 3.11 or later
- SQLite 3
- Windows or Linux for local validation
- Linux is the preferred deployment platform

## Local installation

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[test]"
```

## Required environment variables

Evidence encryption:

```text
SCOPESTREAM_EVIDENCE_KEY=<Fernet key>
```

Encrypted backups:

```text
SCOPESTREAM_BACKUP_KEY=<Fernet key>
```

Generate a key securely:

```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Store keys in a secret manager or OS-protected environment. Never commit keys or put keys in command logs.

Telegram notifications are optional and require:

- `TELEGRAM_BOT_TOKEN`
- `TELEGRAM_CHAT_ID`

## Database

The SQLite database and WAL files require restricted filesystem permissions.
Do not expose the database directory through a web server or shared service account.

## Evidence and reports

Use a private local directory for evidence and reports. Restrict access to the operator account and back up evidence separately with encryption and integrity verification.
