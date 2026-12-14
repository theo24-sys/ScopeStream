from __future__ import annotations

import hashlib
import uuid
from pathlib import Path
from typing import Any

from ..db import Database
from ..repositories import utc_now


class ReportGenerator:
    def __init__(self, database: Database, root: str | Path) -> None:
        self.database = database
        self.root = Path(root)
        self.root.mkdir(parents=True, exist_ok=True)

    def generate(self, finding: dict[str, Any]) -> dict[str, str]:
        evidence_ids = ", ".join(finding.get("evidence_ids", [])) or "None"
        cvss = finding.get("cvss_vector") or "Not supplied"
        cvss_score = finding.get("cvss_score")
        if cvss_score is not None:
            cvss = f"{cvss_score} ({cvss})"

        markdown = (
            f"# {finding['title']}\n\n"
            f"- **Affected asset:** `{finding['asset_identifier']}`\n"
            f"- **Vulnerability classification:** {finding['classification']}\n"
            f"- **Suggested severity:** {finding['suggested_severity']}\n"
            f"- **CVSS:** {cvss}\n"
            f"- **Confirmed by researcher:** "
            f"{'Yes' if finding['confirmed_by_researcher'] else 'No'}\n"
            f"- **Evidence references:** {evidence_ids}\n\n"
            f"## Description\n\n{finding['description']}\n\n"
            f"## Reproduction steps\n\n{finding['reproduction']}\n\n"
            f"## Impact\n\n{finding['impact']}\n\n"
            f"## Remediation recommendations\n\n{finding['remediation']}\n"
        )
        report_id = str(uuid.uuid4())
        path = self.root / f"{finding['id']}-{report_id}.md"
        path.write_text(markdown, encoding="utf-8")
        digest = hashlib.sha256(path.read_bytes()).hexdigest()

        with self.database.transaction() as connection:
            connection.execute(
                """
                INSERT INTO reports(
                    id, finding_id, format, stored_path, sha256, generated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    finding["id"],
                    "markdown",
                    str(path),
                    digest,
                    utc_now(),
                ),
            )
        return {"id": report_id, "path": str(path), "sha256": digest}
