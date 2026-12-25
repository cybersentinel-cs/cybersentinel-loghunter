"""Detection rules for suspicious authentication activity."""

from collections.abc import Iterable

from loghunter.config import DEFAULT_CONFIG, DetectionConfig
from loghunter.models import Finding, LogEvent


def detect_brute_force(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Identify repeated failed authentication events within a time window."""
    raise NotImplementedError("Brute-force detection is planned for the next milestone.")
