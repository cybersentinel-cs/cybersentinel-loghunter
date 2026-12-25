"""High-level analysis orchestration."""

from collections import Counter
from collections.abc import Iterable

from loghunter.config import DEFAULT_CONFIG, DetectionConfig
from loghunter.detector import (
    detect_brute_force,
    detect_cross_platform_account_attack,
    detect_distributed_brute_force,
    detect_success_after_failures,
    detect_username_targeting,
    detect_windows_brute_force,
    detect_windows_success_after_failures,
    detect_windows_username_targeting,
    detect_unusual_login_hours,
    detect_privileged_account_usage,
)
from loghunter.models import Finding, LogEvent
from loghunter.custom_rules import CustomRule, evaluate_custom_rules
from loghunter.threat_intel import detect_ip_reputation_matches
from loghunter.behavioral import detect_behavioral_anomalies
from loghunter.mitre import enrich_finding


def summarize_events(events: Iterable[LogEvent]) -> dict[str, int]:
    """Return basic event counts for a collection of normalized events."""
    return dict(Counter(event.event_type for event in events))


def analyze_events(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
    custom_rules: list[CustomRule] | None = None,
    ip_intel: tuple[str, dict[str, dict]] | None = None,
    behavioral_baseline: dict | None = None,
) -> tuple[dict[str, int], list[Finding]]:
    """Summarize events and run Linux, Windows, and cross-platform detection rules."""
    materialized = list(events)
    findings = []
    findings.extend(detect_brute_force(materialized, config))
    findings.extend(detect_username_targeting(materialized, config))
    findings.extend(detect_success_after_failures(materialized, config))
    findings.extend(detect_distributed_brute_force(materialized, config))
    findings.extend(detect_windows_brute_force(materialized, config))
    findings.extend(detect_windows_username_targeting(materialized, config))
    findings.extend(detect_windows_success_after_failures(materialized, config))
    findings.extend(detect_cross_platform_account_attack(materialized, config))
    findings.extend(detect_unusual_login_hours(materialized, config))
    findings.extend(detect_privileged_account_usage(materialized, config))
    if custom_rules:
        findings.extend(evaluate_custom_rules(materialized, custom_rules))
    if ip_intel:
        findings.extend(detect_ip_reputation_matches(materialized, *ip_intel))
    if behavioral_baseline:
        findings.extend(detect_behavioral_anomalies(materialized, behavioral_baseline))
    findings = [enrich_finding(finding) for finding in findings]
    findings.sort(key=lambda finding: (finding.rule_id, finding.source_ip or ""))
    return summarize_events(materialized), findings
