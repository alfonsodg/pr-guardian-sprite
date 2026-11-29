"""Persistent JSON storage inside the Sprite filesystem."""

import json
from pathlib import Path

from pr_guardian.models import AuditReport


class AuditStore:
    """File-backed audit history store leveraging Sprite persistent storage."""

    def __init__(self, db_path: str) -> None:
        """Initialize store at the configured path.

        Args:
            db_path: Path to the JSON file storing audit reports.
        """
        self._path = Path(db_path)

    def list_reports(self, limit: int = 50) -> list[AuditReport]:
        """Return newest audit reports first."""
        if not self._path.exists():
            return []
        raw = json.loads(self._path.read_text(encoding="utf-8"))
        reports = [AuditReport.model_validate(item) for item in raw]
        return list(reversed(reports[-limit:]))

    def save_report(self, report: AuditReport) -> None:
        """Append an audit report to persistent storage."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        existing: list[dict[str, object]] = []
        if self._path.exists():
            existing = json.loads(self._path.read_text(encoding="utf-8"))
        existing.append(report.model_dump(mode="json"))
        self._path.write_text(json.dumps(existing, indent=2), encoding="utf-8")
