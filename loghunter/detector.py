"""Detection rules for suspicious authentication activity."""

from collections import defaultdict
from collections.abc import Iterable

from loghunter.config import DEFAULT_CONFIG, DetectionConfig
from loghunter.models import Finding, LogEvent


def detect_brute_force(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Detect source IPs with repeated failed logins in a rolling time window."""
    if config.failed_login_threshold < 1 or config.time_window_seconds < 1:
        raise ValueError("Detection thresholds must be positive integers.")

    failures: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == "auth_failed" and event.source_ip and event.timestamp:
            failures[event.source_ip].append(event)

    findings: list[Finding] = []
    for source_ip, records in failures.items():
        records.sort(key=lambda item: item.timestamp)
        left = 0
        for right, current in enumerate(records):
            while (
                current.timestamp - records[left].timestamp
            ).total_seconds() > config.time_window_seconds:
                left += 1
            count = right - left + 1
            if count >= config.failed_login_threshold:
                findings.append(
                    Finding(
                        rule_id="SSH-BRUTE-FORCE-001",
                        severity="high",
                        title="Repeated failed authentication attempts",
                        description=(
                            f"{count} failed authentication attempts from {source_ip} "
                            f"were observed within {config.time_window_seconds} seconds."
                        ),
                        source_ip=source_ip,
                        event_count=count,
                    )
                )
                break
    return sorted(findings, key=lambda finding: finding.source_ip or "")
