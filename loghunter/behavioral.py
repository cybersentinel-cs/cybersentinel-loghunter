"""Local, explicit behavioral baselines for successful account logons."""

from __future__ import annotations

import json
import ipaddress
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from loghunter.models import Finding, LogEvent

SCHEMA_VERSION = 1
MIN_BASELINE_EVENTS = 3
MAX_BASELINE_BYTES = 5 * 1024 * 1024
_SUCCESS_TYPES = {"auth_success", "windows_auth_success"}


def build_behavioral_baseline(events: list[LogEvent]) -> dict[str, Any]:
    """Build a baseline from an explicitly selected trusted historical dataset."""
    accounts: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"successful_logins": 0, "source_ips": set()}
    )
    for event in events:
        if event.event_type not in _SUCCESS_TYPES or not event.username:
            continue
        record = accounts[event.username]
        record["successful_logins"] += 1
        if event.source_ip:
            record["source_ips"].add(event.source_ip)

    users = {
        username: {
            "successful_logins": record["successful_logins"],
            "source_ips": sorted(record["source_ips"]),
        }
        for username, record in sorted(accounts.items())
        if record["successful_logins"] >= MIN_BASELINE_EVENTS and record["source_ips"]
    }
    if not users:
        raise ValueError(
            "No account has enough successful logons with source IP data to build a baseline "
            f"(minimum: {MIN_BASELINE_EVENTS})."
        )
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "minimum_events": MIN_BASELINE_EVENTS,
        "accounts": users,
    }


def write_behavioral_baseline(events: list[LogEvent], destination: Path) -> None:
    """Build and write a JSON baseline without modifying source logs."""
    baseline = build_behavioral_baseline(events)
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(baseline, indent=2) + "\n", encoding="utf-8")


def load_behavioral_baseline(path: Path) -> dict[str, Any]:
    """Load and strictly validate a versioned local baseline."""
    source = Path(path)
    if not source.is_file():
        raise ValueError(f"Baseline file does not exist: {source}")
    if source.stat().st_size > MAX_BASELINE_BYTES:
        raise ValueError("Baseline file exceeds the 5 MB size limit.")
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read baseline JSON: {exc}") from exc
    if not isinstance(data, dict) or set(data) != {
        "schema_version", "generated_at", "minimum_events", "accounts"
    }:
        raise ValueError("Baseline must contain exactly the required schema fields.")
    if type(data["schema_version"]) is not int or data["schema_version"] != SCHEMA_VERSION:
        raise ValueError("Unsupported baseline schema_version; expected integer 1.")
    if not isinstance(data["generated_at"], str) or not data["generated_at"].isascii():
        raise ValueError("Baseline generated_at must be an ASCII timestamp string.")
    try:
        generated_at = datetime.fromisoformat(data["generated_at"].replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("Baseline generated_at must be a valid ISO-8601 timestamp.") from exc
    if (
        generated_at.tzinfo is None
        or generated_at.utcoffset() != timezone.utc.utcoffset(generated_at)
    ):
        raise ValueError("Baseline generated_at must include a UTC timezone.")
    if type(data["minimum_events"]) is not int or data["minimum_events"] != MIN_BASELINE_EVENTS:
        raise ValueError(f"Baseline minimum_events must equal {MIN_BASELINE_EVENTS}.")
    accounts = data["accounts"]
    if not isinstance(accounts, dict) or not accounts or len(accounts) > 100000:
        raise ValueError(
            "Baseline accounts must be a non-empty object with at most 100000 entries."
        )
    for username, record in accounts.items():
        if not isinstance(username, str) or not username or not username.isprintable():
            raise ValueError("Baseline usernames must be non-empty printable strings.")
        if not isinstance(record, dict) or set(record) != {"successful_logins", "source_ips"}:
            raise ValueError(f"Invalid baseline record for account {username!r}.")
        count = record["successful_logins"]
        ips = record["source_ips"]
        if type(count) is not int or count < MIN_BASELINE_EVENTS:
            raise ValueError(f"Invalid successful_logins count for account {username!r}.")
        if not isinstance(ips, list) or any(not isinstance(ip, str) for ip in ips):
            raise ValueError(f"Invalid source_ips for account {username!r}.")
        if len(ips) != len(set(ips)):
            raise ValueError(f"Duplicate source IP in baseline account {username!r}.")
        try:
            for ip in ips:
                ipaddress.ip_address(ip)
        except ValueError as exc:
            raise ValueError(f"Invalid source IP in baseline account {username!r}.") from exc
    return data


def detect_behavioral_anomalies(
    events: list[LogEvent], baseline: dict[str, Any]
) -> list[Finding]:
    """Flag successful logons from source IPs absent from an account's baseline."""
    findings: list[Finding] = []
    observed: dict[tuple[str, str], int] = defaultdict(int)
    known_accounts = baseline["accounts"]
    for event in events:
        if (
            event.event_type in _SUCCESS_TYPES
            and event.username in known_accounts
            and event.source_ip
            and event.source_ip not in known_accounts[event.username]["source_ips"]
        ):
            observed[(event.username, event.source_ip)] += 1
    for (username, source_ip), count in sorted(observed.items()):
        findings.append(
            Finding(
                rule_id="BEHAVIOR-NEW-SOURCE-IP-001",
                severity="medium",
                title="Successful logon from an unobserved account source IP",
                description=(
                    f"Account '{username}' authenticated successfully {count} time(s) "
                    f"from {source_ip}, which is absent from its local baseline. "
                    "Validate VPN, proxy, DHCP, cloud, and asset changes before escalation."
                ),
                source_ip=source_ip,
                event_count=count,
            )
        )
    return findings
