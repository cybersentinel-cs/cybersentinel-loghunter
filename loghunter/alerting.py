"""Structured alert creation and append-only JSONL output."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any

from loghunter.models import Finding
from loghunter.risk import score_finding

SEVERITY_ORDER = {"low": 10, "medium": 20, "high": 30, "critical": 40}


def build_alert(finding: Finding, source_file: str) -> dict[str, Any]:
    """Build a self-contained alert with a unique, deterministic event identifier."""
    created_at = datetime.now(timezone.utc).isoformat()
    scored = score_finding(finding)
    identity = "|".join(
        (
            finding.rule_id,
            finding.source_ip or "",
            finding.title,
            created_at,
        )
    )
    alert_id = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:24]
    return {
        "schema_version": "1.0",
        "alert_id": alert_id,
        "created_at": created_at,
        "source_file": source_file,
        "rule_id": finding.rule_id,
        "severity": finding.severity.lower(),
        "risk_score": scored["risk_score"],
        "risk_level": scored["risk_level"],
        "title": finding.title,
        "description": finding.description,
        "source_ip": finding.source_ip,
        "event_count": finding.event_count,
        "status": "new",
    }


def meets_minimum_severity(severity: str, minimum: str) -> bool:
    """Return whether severity meets the configured minimum severity."""
    if minimum not in SEVERITY_ORDER:
        raise ValueError(f"Unsupported minimum severity: {minimum}")
    if severity not in SEVERITY_ORDER:
        raise ValueError(f"Unsupported alert severity: {severity}")
    return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[minimum]


def append_jsonl_alert(alert: dict[str, Any], destination: Path) -> None:
    """Append one JSON object to a JSON Lines file without replacing prior alerts."""
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(alert, ensure_ascii=False, separators=(",", ":")))
        handle.write("\n")
