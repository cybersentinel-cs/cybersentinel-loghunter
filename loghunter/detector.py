"""Detection rules for suspicious authentication activity."""

from collections import defaultdict
from collections.abc import Iterable

from loghunter.config import DEFAULT_CONFIG, DetectionConfig
from loghunter.models import Finding, LogEvent


def _validate_config(config: DetectionConfig) -> None:
    """Reject invalid detection thresholds before processing events."""
    thresholds = (
        config.failed_login_threshold,
        config.time_window_seconds,
        config.username_failed_login_threshold,
        config.success_after_failures_threshold,
        config.distributed_failed_login_threshold,
        config.distributed_min_source_ips,
    )
    if any(value < 1 for value in thresholds):
        raise ValueError("Detection thresholds must be positive integers.")


def _has_threshold_in_window(
    records: list[LogEvent],
    threshold: int,
    window_seconds: int,
) -> int:
    """Return the largest count found in any rolling time window."""
    records.sort(key=lambda item: item.timestamp)
    left = 0
    largest_count = 0
    for right, current in enumerate(records):
        while (
            current.timestamp - records[left].timestamp
        ).total_seconds() > window_seconds:
            left += 1
        largest_count = max(largest_count, right - left + 1)
        if largest_count >= threshold:
            return largest_count
    return largest_count


def detect_brute_force(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Detect source IPs with repeated failed logins in a rolling time window."""
    _validate_config(config)
    failures: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == "auth_failed" and event.source_ip and event.timestamp:
            failures[event.source_ip].append(event)

    findings: list[Finding] = []
    for source_ip, records in failures.items():
        count = _has_threshold_in_window(
            records, config.failed_login_threshold, config.time_window_seconds
        )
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
    return sorted(findings, key=lambda finding: finding.source_ip or "")


def detect_username_targeting(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Detect repeated failures against one username, across source IPs."""
    _validate_config(config)
    failures: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if event.event_type == "auth_failed" and event.username and event.timestamp:
            failures[event.username].append(event)

    findings = []
    for username, records in failures.items():
        count = _has_threshold_in_window(
            records,
            config.username_failed_login_threshold,
            config.time_window_seconds,
        )
        if count >= config.username_failed_login_threshold:
            source_ips = {record.source_ip for record in records if record.source_ip}
            source_ip = next(iter(source_ips)) if len(source_ips) == 1 else None
            findings.append(
                Finding(
                    rule_id="SSH-BRUTE-FORCE-002",
                    severity="medium",
                    title="Repeated authentication failures against one account",
                    description=(
                        f"Username '{username}' received {count} failed authentication "
                        f"attempts within {config.time_window_seconds} seconds."
                    ),
                    source_ip=source_ip,
                    event_count=count,
                )
            )
    return sorted(findings, key=lambda finding: finding.title)


def detect_success_after_failures(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Detect a success preceded by repeated failures for the same IP and username."""
    _validate_config(config)
    grouped: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for event in events:
        if (
            event.timestamp
            and event.source_ip
            and event.username
            and event.event_type in {"auth_failed", "auth_success"}
        ):
            grouped[(event.source_ip, event.username)].append(event)

    findings = []
    for (source_ip, username), records in grouped.items():
        records.sort(key=lambda item: item.timestamp)
        failures: list[LogEvent] = []
        reported = False
        for event in records:
            if event.event_type == "auth_failed":
                failures.append(event)
                failures = [
                    failure
                    for failure in failures
                    if (event.timestamp - failure.timestamp).total_seconds()
                    <= config.time_window_seconds
                ]
            elif event.event_type == "auth_success":
                recent_failures = [
                    failure
                    for failure in failures
                    if 0 <= (event.timestamp - failure.timestamp).total_seconds()
                    <= config.time_window_seconds
                ]
                if len(recent_failures) >= config.success_after_failures_threshold:
                    findings.append(
                        Finding(
                            rule_id="SSH-AUTH-SUCCESS-AFTER-FAILURES-001",
                            severity="high",
                            title="Successful login after repeated failures",
                            description=(
                                f"Username '{username}' authenticated successfully from "
                                f"{source_ip} after {len(recent_failures)} failed attempts "
                                f"within {config.time_window_seconds} seconds."
                            ),
                            source_ip=source_ip,
                            event_count=len(recent_failures) + 1,
                        )
                    )
                    reported = True
                    break
        if reported:
            continue
    return sorted(findings, key=lambda finding: finding.source_ip or "")


def detect_distributed_brute_force(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Detect multiple source IPs failing against the same username."""
    _validate_config(config)
    failures: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if (
            event.event_type == "auth_failed"
            and event.username
            and event.source_ip
            and event.timestamp
        ):
            failures[event.username].append(event)

    findings = []
    for username, records in failures.items():
        count = _has_threshold_in_window(
            records,
            config.distributed_failed_login_threshold,
            config.time_window_seconds,
        )
        if count < config.distributed_failed_login_threshold:
            continue
        records.sort(key=lambda item: item.timestamp)
        for right, current in enumerate(records):
            window = [
                record
                for record in records[: right + 1]
                if (current.timestamp - record.timestamp).total_seconds()
                <= config.time_window_seconds
            ]
            source_ips = {record.source_ip for record in window}
            if (
                len(window) >= config.distributed_failed_login_threshold
                and len(source_ips) >= config.distributed_min_source_ips
            ):
                findings.append(
                    Finding(
                        rule_id="SSH-DISTRIBUTED-BRUTE-FORCE-001",
                        severity="high",
                        title="Distributed brute-force activity against one account",
                        description=(
                            f"Username '{username}' received {len(window)} failed "
                            f"attempts from {len(source_ips)} source IPs within "
                            f"{config.time_window_seconds} seconds."
                        ),
                        event_count=len(window),
                    )
                )
                break
    return sorted(findings, key=lambda finding: finding.title)
