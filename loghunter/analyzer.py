"""High-level analysis orchestration."""

from collections import Counter
from collections.abc import Iterable

from loghunter.config import DEFAULT_CONFIG, DetectionConfig
from loghunter.detector import detect_brute_force
from loghunter.models import Finding, LogEvent


def summarize_events(events: Iterable[LogEvent]) -> dict[str, int]:
    """Return basic event counts for a collection of normalized events."""
    return dict(Counter(event.event_type for event in events))


def analyze_events(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> tuple[dict[str, int], list[Finding]]:
    """Summarize events and run the configured detection rules."""
    materialized = list(events)
    return summarize_events(materialized), detect_brute_force(materialized, config)
