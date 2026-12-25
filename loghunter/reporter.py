"""Export analysis summaries and findings."""

import csv
import json
from pathlib import Path
from typing import Any


def write_json_report(data: dict[str, Any], destination: Path) -> None:
    """Write a machine-readable JSON report."""
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2, default=str) + "\n", encoding="utf-8")


def write_csv_report(data: dict[str, Any], destination: Path) -> None:
    """Write findings as CSV rows."""
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    findings = data.get("findings", [])
    fieldnames = [
        "rule_id",
        "severity",
        "risk_score",
        "risk_level",
        "title",
        "description",
        "source_ip",
        "event_count",
        "mitre_attack",
    ]
    with target.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            row = dict(finding)
            if isinstance(row.get("mitre_attack"), (list, tuple)):
                row["mitre_attack"] = json.dumps(row["mitre_attack"], sort_keys=True)
            writer.writerow(row)


def write_text_report(data: dict[str, Any], destination: Path) -> None:
    """Write a concise human-readable report."""
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = ["CyberSentinel LogHunter Report", "=" * 30, "", "Event summary:"]
    for event_type, count in sorted(data.get("summary", {}).items()):
        lines.append(f"- {event_type}: {count}")
    assessment = data.get("risk_assessment", {"risk_score": 0, "risk_level": "low"})
    lines.extend([
        "",
        f"Overall risk: {assessment['risk_level'].upper()} ({assessment['risk_score']}/100)",
        f"Findings: {len(data.get('findings', []))}",
    ])
    for finding in data.get("findings", []):
        lines.append(
            f"- [{finding.get('severity', 'unknown').upper()}] "
            f"[{finding.get('risk_level', 'unknown').upper()} "
            f"{finding.get('risk_score', 0)}/100] "
            f"{finding.get('title', 'Untitled')} "
            f"({finding.get('source_ip') or 'unknown source'})"
        )
        lines.append(f"  {finding.get('description', '')}")
    target.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_report(data: dict[str, Any], destination: Path, report_format: str) -> None:
    """Write a report in JSON, CSV, or plain-text format."""
    writers = {
        "json": write_json_report,
        "csv": write_csv_report,
        "txt": write_text_report,
    }
    try:
        writer = writers[report_format.lower()]
    except KeyError as exc:
        raise ValueError("Unsupported report format. Choose json, csv, or txt.") from exc
    writer(data, destination)
