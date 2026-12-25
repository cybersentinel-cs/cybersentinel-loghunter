"""Tests for Windows-specific and cross-platform authentication detection."""

from datetime import datetime, timedelta, timezone

import pytest

from loghunter.analyzer import analyze_events
from loghunter.config import DetectionConfig
from loghunter.detector import (
    detect_cross_platform_account_attack,
    detect_windows_brute_force,
    detect_windows_success_after_failures,
    detect_windows_username_targeting,
)
from loghunter.models import LogEvent


def make_event(offset, event_type, source_ip="198.51.100.7", username="alice"):
    base = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)
    return LogEvent(
        timestamp=base + timedelta(seconds=offset),
        hostname="host",
        service="Security-Auditing" if event_type.startswith("windows_") else "sshd",
        message=event_type,
        source_ip=source_ip,
        username=username,
        event_type=event_type,
        event_id="4625" if event_type == "windows_auth_failed" else None,
    )


def test_windows_brute_force_detects_repeated_failures_from_one_ip():
    events = [
        make_event(offset, "windows_auth_failed")
        for offset in (0, 30, 60, 90, 120)
    ]

    findings = detect_windows_brute_force(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "WINDOWS-BRUTE-FORCE-001"
    assert findings[0].source_ip == "198.51.100.7"
    assert findings[0].event_count == 5


def test_windows_username_targeting_correlates_multiple_ips():
    events = [
        make_event(offset, "windows_auth_failed", f"198.51.100.{index}")
        for index, offset in enumerate((0, 10, 20, 30, 40), start=1)
    ]

    findings = detect_windows_username_targeting(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "WINDOWS-BRUTE-FORCE-002"
    assert findings[0].source_ip is None
    assert findings[0].event_count == 5


def test_windows_success_after_failures_requires_same_ip_and_username():
    events = [
        make_event(0, "windows_auth_failed"),
        make_event(10, "windows_auth_failed"),
        make_event(20, "windows_auth_failed"),
        make_event(30, "windows_auth_success"),
    ]

    findings = detect_windows_success_after_failures(events)

    assert len(findings) == 1
    assert findings[0].rule_id == "WINDOWS-AUTH-SUCCESS-AFTER-FAILURES-001"
    assert findings[0].event_count == 4


def test_windows_success_after_failures_does_not_mix_linux_events():
    events = [
        make_event(0, "windows_auth_failed"),
        make_event(10, "windows_auth_failed"),
        make_event(20, "auth_failed"),
        make_event(30, "windows_auth_success"),
    ]

    assert detect_windows_success_after_failures(events) == []


def test_cross_platform_detection_requires_both_platforms():
    linux_only = [
        make_event(offset, "auth_failed")
        for offset in (0, 10, 20, 30, 40, 50)
    ]
    assert detect_cross_platform_account_attack(linux_only) == []

    mixed = [
        make_event(0, "auth_failed"),
        make_event(10, "auth_failed"),
        make_event(20, "auth_failed"),
        make_event(30, "auth_failed"),
        make_event(40, "windows_auth_failed"),
        make_event(50, "windows_auth_failed"),
    ]

    findings = detect_cross_platform_account_attack(mixed)

    assert len(findings) == 1
    assert findings[0].rule_id == "CROSS-PLATFORM-AUTH-ATTACK-001"
    assert findings[0].event_count == 6
    assert "4 Linux, 2 Windows" in findings[0].description


def test_cross_platform_detection_requires_shared_username():
    events = [
        make_event(offset, "auth_failed", username="alice")
        for offset in (0, 10, 20, 30)
    ] + [
        make_event(offset, "windows_auth_failed", username="bob")
        for offset in (40, 50)
    ]

    assert detect_cross_platform_account_attack(events) == []


def test_cross_platform_detection_expires_events_outside_window():
    events = [
        make_event(0, "auth_failed"),
        make_event(1, "auth_failed"),
        make_event(2, "auth_failed"),
        make_event(3, "auth_failed"),
        make_event(4, "windows_auth_failed"),
        make_event(301, "windows_auth_failed"),
    ]

    assert detect_cross_platform_account_attack(events) == []


def test_analyzer_runs_windows_and_cross_platform_rules():
    events = [
        make_event(offset, "windows_auth_failed")
        for offset in (0, 10, 20, 30, 40)
    ]

    _, findings = analyze_events(events)

    assert {finding.rule_id for finding in findings} == {
        "WINDOWS-BRUTE-FORCE-001",
        "WINDOWS-BRUTE-FORCE-002",
    }


@pytest.mark.parametrize(
    "config",
    [
        DetectionConfig(windows_failed_login_threshold=0),
        DetectionConfig(cross_platform_failed_login_threshold=0),
        DetectionConfig(cross_platform_min_events_per_platform=0),
    ],
)
def test_new_detection_thresholds_must_be_positive(config):
    with pytest.raises(ValueError, match="positive integers"):
        detect_windows_brute_force([], config)
