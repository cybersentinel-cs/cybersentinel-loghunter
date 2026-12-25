"""High-level analysis orchestration."""

from collections import Counter
from collections.abc import Iterable

from loghunter.config import DEFAULT_CONFIG, DetectionConfig
from loghunter.detector import (
    detect_brute_force,
    detect_distributed_brute_force,
    detect_success_after_failures,
    detect_username_targeting,
)
from loghunter.models import Finding, LogEvent


def summarize_events(events: Iterable[LogEvent]) -> dict[str, int]:
    """Return basic event counts for a collection of normalized events."""
    return dict(Counter(event.event_type for event in events))


def analyze_events(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> tuple[dict[str, int], list[Finding]]:
    """Summarize events and run all configured authentication detection rules."""
    materialized = list(events)
    findings = []
    findings.extend(detect_brute_force(materialized, config))
    findings.extend(detect_username_targeting(materialized, config))
    findings.extend(detect_success_after_failures(materialized, config))
    findings.extend(detect_distributed_brute_force(materialized, config))
    findings.sort(key=lambda finding: (finding.rule_id, finding.source_ip or ""))
    return summarize_events(materialized), findings
