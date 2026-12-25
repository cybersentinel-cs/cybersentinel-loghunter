"""Detection rules for suspicious authentication activity."""

from collections import defaultdict, deque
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
        config.windows_failed_login_threshold,
        config.cross_platform_failed_login_threshold,
        config.cross_platform_min_events_per_platform,
        config.privileged_use_threshold,
    )
    if any(
        not isinstance(value, int) or isinstance(value, bool) or value < 1
        for value in thresholds
    ):
        raise ValueError("Detection thresholds must be positive integers.")
    hours = (config.unusual_login_start_hour_utc, config.unusual_login_end_hour_utc)
    if any(
        not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 23
        for value in hours
    ):
        raise ValueError("UTC login hours must be integers between 0 and 23.")
    if hours[0] == hours[1]:
        raise ValueError("UTC login start and end hours must be different.")


def _first_threshold_window(
    records: list[LogEvent],
    threshold: int,
    window_seconds: int,
) -> list[LogEvent]:
    """Return the first rolling window reaching a threshold in O(n log n)."""
    ordered = sorted(records, key=lambda item: item.timestamp)
    left = 0
    for right, current in enumerate(ordered):
        while (
            current.timestamp - ordered[left].timestamp
        ).total_seconds() > window_seconds:
            left += 1
        if right - left + 1 >= threshold:
            return ordered[left : right + 1]
    return []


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
        window = _first_threshold_window(
            records, config.failed_login_threshold, config.time_window_seconds
        )
        if window:
            findings.append(
                Finding(
                    rule_id="SSH-BRUTE-FORCE-001",
                    severity="high",
                    title="Repeated failed authentication attempts",
                    description=(
                        f"{len(window)} failed authentication attempts from {source_ip} "
                        f"were observed within {config.time_window_seconds} seconds."
                    ),
                    source_ip=source_ip,
                    event_count=len(window),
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
        window = _first_threshold_window(
            records,
            config.username_failed_login_threshold,
            config.time_window_seconds,
        )
        if window:
            source_ips = {record.source_ip for record in window if record.source_ip}
            source_ip = next(iter(source_ips)) if len(source_ips) == 1 else None
            findings.append(
                Finding(
                    rule_id="SSH-BRUTE-FORCE-002",
                    severity="medium",
                    title="Repeated authentication failures against one account",
                    description=(
                        f"Username '{username}' received {len(window)} failed authentication "
                        f"attempts within {config.time_window_seconds} seconds."
                    ),
                    source_ip=source_ip,
                    event_count=len(window),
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
        recent_failures: deque[LogEvent] = deque()
        for event in records:
            if event.event_type == "auth_failed":
                recent_failures.append(event)
                while (
                    event.timestamp - recent_failures[0].timestamp
                ).total_seconds() > config.time_window_seconds:
                    recent_failures.popleft()
            elif event.event_type == "auth_success":
                while recent_failures and (
                    event.timestamp - recent_failures[0].timestamp
                ).total_seconds() > config.time_window_seconds:
                    recent_failures.popleft()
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
                    break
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
        ordered = sorted(records, key=lambda item: item.timestamp)
        active: deque[LogEvent] = deque()
        ip_counts: dict[str, int] = defaultdict(int)
        for event in ordered:
            active.append(event)
            ip_counts[event.source_ip] += 1
            while (
                event.timestamp - active[0].timestamp
            ).total_seconds() > config.time_window_seconds:
                expired = active.popleft()
                ip_counts[expired.source_ip] -= 1
                if ip_counts[expired.source_ip] == 0:
                    del ip_counts[expired.source_ip]

            if (
                len(active) >= config.distributed_failed_login_threshold
                and len(ip_counts) >= config.distributed_min_source_ips
            ):
                findings.append(
                    Finding(
                        rule_id="SSH-DISTRIBUTED-BRUTE-FORCE-001",
                        severity="high",
                        title="Distributed brute-force activity against one account",
                        description=(
                            f"Username '{username}' received {len(active)} failed "
                            f"attempts from {len(ip_counts)} source IPs within "
                            f"{config.time_window_seconds} seconds."
                        ),
                        event_count=len(active),
                    )
                )
                break
    return sorted(findings, key=lambda finding: finding.title)



def detect_windows_brute_force(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Detect repeated Windows authentication failures from one source IP."""
    _validate_config(config)
    failures: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if (
            event.event_type == "windows_auth_failed"
            and event.source_ip
            and event.timestamp
        ):
            failures[event.source_ip].append(event)

    findings = []
    for source_ip, records in failures.items():
        window = _first_threshold_window(
            records, config.windows_failed_login_threshold, config.time_window_seconds
        )
        if window:
            findings.append(
                Finding(
                    rule_id="WINDOWS-BRUTE-FORCE-001",
                    severity="high",
                    title="Repeated Windows authentication failures",
                    description=(
                        f"{len(window)} Windows authentication failures from {source_ip} "
                        f"were observed within {config.time_window_seconds} seconds."
                    ),
                    source_ip=source_ip,
                    event_count=len(window),
                )
            )
    return sorted(findings, key=lambda finding: finding.source_ip or "")


def detect_windows_username_targeting(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Detect repeated Windows authentication failures against one username."""
    _validate_config(config)
    failures: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if (
            event.event_type == "windows_auth_failed"
            and event.username
            and event.timestamp
        ):
            failures[event.username].append(event)

    findings = []
    for username, records in failures.items():
        window = _first_threshold_window(
            records,
            config.username_failed_login_threshold,
            config.time_window_seconds,
        )
        if window:
            ips = {record.source_ip for record in window if record.source_ip}
            findings.append(
                Finding(
                    rule_id="WINDOWS-BRUTE-FORCE-002",
                    severity="medium",
                    title="Repeated Windows authentication failures against one account",
                    description=(
                        f"Windows account '{username}' received {len(window)} failed "
                        f"authentication attempts within {config.time_window_seconds} seconds."
                    ),
                    source_ip=next(iter(ips)) if len(ips) == 1 else None,
                    event_count=len(window),
                )
            )
    return sorted(findings, key=lambda finding: finding.title)


def detect_windows_success_after_failures(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Detect a Windows logon success after repeated failures for the same IP and account."""
    _validate_config(config)
    grouped: dict[tuple[str, str], list[LogEvent]] = defaultdict(list)
    for event in events:
        if (
            event.timestamp
            and event.source_ip
            and event.username
            and event.event_type in {"windows_auth_failed", "windows_auth_success"}
        ):
            grouped[(event.source_ip, event.username)].append(event)

    findings = []
    for (source_ip, username), records in grouped.items():
        records.sort(key=lambda item: item.timestamp)
        recent_failures: deque[LogEvent] = deque()
        for event in records:
            if event.event_type == "windows_auth_failed":
                recent_failures.append(event)
                while (
                    event.timestamp - recent_failures[0].timestamp
                ).total_seconds() > config.time_window_seconds:
                    recent_failures.popleft()
            elif event.event_type == "windows_auth_success":
                while recent_failures and (
                    event.timestamp - recent_failures[0].timestamp
                ).total_seconds() > config.time_window_seconds:
                    recent_failures.popleft()
                if len(recent_failures) >= config.success_after_failures_threshold:
                    findings.append(
                        Finding(
                            rule_id="WINDOWS-AUTH-SUCCESS-AFTER-FAILURES-001",
                            severity="high",
                            title="Successful Windows logon after repeated failures",
                            description=(
                                f"Windows account '{username}' logged on successfully from "
                                f"{source_ip} after {len(recent_failures)} failed attempts "
                                f"within {config.time_window_seconds} seconds."
                            ),
                            source_ip=source_ip,
                            event_count=len(recent_failures) + 1,
                        )
                    )
                    break
    return sorted(findings, key=lambda finding: finding.source_ip or "")


def detect_cross_platform_account_attack(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Correlate failed authentication against one account across Linux and Windows."""
    _validate_config(config)
    failures: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if (
            event.timestamp
            and event.username
            and event.event_type in {"auth_failed", "windows_auth_failed"}
        ):
            failures[event.username].append(event)

    findings = []
    for username, records in failures.items():
        ordered = sorted(records, key=lambda item: item.timestamp)
        active: deque[LogEvent] = deque()
        platform_counts: dict[str, int] = {"linux": 0, "windows": 0}
        for event in ordered:
            platform = "windows" if event.event_type == "windows_auth_failed" else "linux"
            active.append(event)
            platform_counts[platform] += 1
            while (
                event.timestamp - active[0].timestamp
            ).total_seconds() > config.time_window_seconds:
                expired = active.popleft()
                expired_platform = (
                    "windows" if expired.event_type == "windows_auth_failed" else "linux"
                )
                platform_counts[expired_platform] -= 1

            if (
                len(active) >= config.cross_platform_failed_login_threshold
                and all(
                    platform_counts[name] >= config.cross_platform_min_events_per_platform
                    for name in ("linux", "windows")
                )
            ):
                source_ips = sorted(
                    {item.source_ip for item in active if item.source_ip}
                )
                findings.append(
                    Finding(
                        rule_id="CROSS-PLATFORM-AUTH-ATTACK-001",
                        severity="high",
                        title="Authentication failures against one account across platforms",
                        description=(
                            f"Account '{username}' received {len(active)} failed "
                            f"authentication attempts across Linux and Windows "
                            f"({platform_counts['linux']} Linux, "
                            f"{platform_counts['windows']} Windows) within "
                            f"{config.time_window_seconds} seconds. "
                            "Observed source IPs: "
                            f"{', '.join(source_ips) if source_ips else 'unknown'}."
                        ),
                        event_count=len(active),
                    )
                )
                break
    return sorted(findings, key=lambda finding: finding.title)



def detect_unusual_login_hours(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Detect successful logons outside the configured UTC login-hour interval."""
    _validate_config(config)
    unusual: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if (
            event.timestamp
            and event.username
            and event.event_type in {"auth_success", "windows_auth_success"}
        ):
            hour = event.timestamp.hour
            start = config.unusual_login_start_hour_utc
            end = config.unusual_login_end_hour_utc
            inside_window = (
                start <= hour < end
                if start < end
                else hour >= start or hour < end
            )
            if not inside_window:
                unusual[event.username].append(event)

    findings = []
    for username, records in unusual.items():
        findings.append(
            Finding(
                rule_id="AUTH-UNUSUAL-HOURS-001",
                severity="medium",
                title="Successful login outside configured UTC hours",
                description=(
                    f"Account '{username}' had {len(records)} successful login(s) "
                    f"outside the configured UTC interval "
                    f"[{config.unusual_login_start_hour_utc:02d}:00, "
                    f"{config.unusual_login_end_hour_utc:02d}:00). "
                    "Validate the account's schedule, timezone, and operational context."
                ),
                source_ip=records[0].source_ip,
                event_count=len(records),
            )
        )
    return sorted(findings, key=lambda finding: finding.title)


def detect_privileged_account_usage(
    events: Iterable[LogEvent],
    config: DetectionConfig = DEFAULT_CONFIG,
) -> list[Finding]:
    """Detect repeated Linux sudo or Windows special-privilege events per account."""
    _validate_config(config)
    privileged: dict[str, list[LogEvent]] = defaultdict(list)
    for event in events:
        if (
            event.timestamp
            and event.username
            and event.event_type in {"sudo", "windows_privilege_use"}
        ):
            privileged[event.username].append(event)

    findings = []
    for username, records in privileged.items():
        window = _first_threshold_window(
            records,
            config.privileged_use_threshold,
            config.time_window_seconds,
        )
        if window:
            platforms = {
                "Windows" if item.event_type == "windows_privilege_use" else "Linux"
                for item in window
            }
            findings.append(
                Finding(
                    rule_id="PRIVILEGED-ACCOUNT-USE-001",
                    severity="high",
                    title="Repeated privileged account activity",
                    description=(
                        f"Account '{username}' generated {len(window)} privileged-use "
                        f"events across {', '.join(sorted(platforms))} within "
                        f"{config.time_window_seconds} seconds. Review command context, "
                        "target account, and authorization."
                    ),
                    source_ip=next(
                        (item.source_ip for item in window if item.source_ip), None
                    ),
                    event_count=len(window),
                )
            )
    return sorted(findings, key=lambda finding: finding.title)
