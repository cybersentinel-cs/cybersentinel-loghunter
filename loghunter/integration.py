"""Opt-in normalization for CyberSentinel suite integration reports."""

from pathlib import Path
from typing import Any


def to_integration_report(
    native_report: dict[str, Any], case_id: str | None = None
) -> dict[str, Any]:
    """Convert a native LogHunter report into Integration Report schema v1.0."""
    source_reference = Path(str(native_report.get("source_file", "unknown"))).name
    findings = []
    observables: list[dict[str, str]] = []
    seen_ips: set[str] = set()

    for finding in native_report.get("findings", []):
        normalized: dict[str, Any] = {
            "rule_id": str(finding["rule_id"]),
            "title": str(finding["title"]),
            "description": str(finding["description"]),
            "severity": str(finding.get("severity", "unknown")).lower(),
            "evidence_refs": [source_reference],
        }
        techniques = finding.get("mitre_attack", [])
        technique_ids = [
            item["technique_id"]
            for item in techniques
            if isinstance(item, dict) and item.get("technique_id")
        ]
        if technique_ids:
            normalized["mitre_attack"] = technique_ids

        source_ip = finding.get("source_ip")
        if source_ip:
            normalized["observables"] = [{"type": "ip", "value": str(source_ip)}]
            if source_ip not in seen_ips:
                observables.append({"type": "ip", "value": str(source_ip)})
                seen_ips.add(source_ip)
        findings.append(normalized)

    report: dict[str, Any] = {
        "schema_version": "1.0",
        "report_type": "log_analysis",
        "tool": "CyberSentinel LogHunter",
        "tool_version": str(native_report.get("version", "0.1.0")),
        "generated_at": native_report["generated_at"],
        "summary": {
            "total_events": native_report.get("total_events", 0),
            "finding_count": len(findings),
            "event_counts": native_report.get("summary", {}),
            "risk_assessment": native_report.get("risk_assessment", {}),
        },
        "findings": findings,
        "observables": observables,
        "artifacts": [{"reference": source_reference, "role": "source"}],
        "provenance": {
            "source": "local_log_file",
            "filters": native_report.get("filters", {}),
            "mitre_attack_metadata_snapshot": native_report.get(
                "mitre_attack_metadata_snapshot"
            ),
        },
        "data": native_report,
    }
    if case_id:
        report["case_id"] = case_id
    return report
