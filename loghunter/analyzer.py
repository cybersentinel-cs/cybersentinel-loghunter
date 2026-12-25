"""High-level analysis orchestration."""

from collections import Counter
from collections.abc import Iterable

from loghunter.models import Finding, LogEvent


def summarize_events(events: Iterable[LogEvent]) -> dict[str, int]:
    """Return basic event counts for a collection of normalized events."""
    counts = Counter(event.event_type for event in events)
    return dict(counts)


def analyze_events(events: Iterable[LogEvent]) -> tuple[dict[str, int], list[Finding]]:
    """Run the configured analysis pipeline."""
    materialized = list(events)
    return summarize_events(materialized), []
