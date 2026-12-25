"""Tests for unusual login hours and privileged account activity."""

from datetime import datetime, timedelta, timezone

import pytest

from loghunter.analyzer import analyze_events
from loghunter.config import DetectionConfig
from loghunter.detector import (
    detect_privileged_account_usage,
    detect_unusual_login_hours,
)
from loghunter.models import LogEvent


def event(hour, event_type, username="alice", offset=0):
    timestamp = datetime(2026, 12, 25, hour, 0, tzinfo=timezone.utc)
    return LogEvent(
        timestamp=timestamp + timedelta(seconds=offset),
        hostname="host",
        service="sudo" if event_type == "sudo" else "Security-Auditing",
        message=event_type,
        username=username,
        event_type=event_type,
    )


def test_unusual_hours_detects_success_outside_utc_window():
    events = [
        event(2, "auth_success"),
        event(10, "auth_success"),
        event(23, "windows_auth_success"),
    ]
    findings = detect_unusual_login_hours(events)
    assert len(findings) == 1
    assert findings[0].rule_id == "AUTH-UNUSUAL-HOURS-001"
    assert findings[0].event_count == 2
    assert "UTC interval [06:00, 22:00)" in findings[0].description


def test_unusual_hours_supports_overnight_allowed_window():
    config = DetectionConfig(
        unusual_login_start_hour_utc=22,
        unusual_login_end_hour_utc=6,
    )
    events = [
        event(23, "auth_success"),
        event(3, "auth_success"),
        event(12, "auth_success"),
    ]
    findings = detect_unusual_login_hours(events, config)
    assert len(findings) == 1
    assert findings[0].event_count == 1


def test_unusual_hours_ignores_failed_logins_and_missing_usernames():
    events = [
        event(2, "auth_failed"),
        event(2, "auth_success", username=None),
    ]
    assert detect_unusual_login_hours(events) == []


def test_privileged_usage_detects_repeated_linux_and_windows_events():
    events = [
        event(10, "sudo", offset=0),
        event(10, "windows_privilege_use", offset=30),
        event(10, "sudo", offset=60),
    ]
    findings = detect_privileged_account_usage(events)
    assert len(findings) == 1
    assert findings[0].rule_id == "PRIVILEGED-ACCOUNT-USE-001"
    assert findings[0].event_count == 3
    assert "Linux, Windows" in findings[0].description


def test_privileged_usage_requires_configured_threshold():
    config = DetectionConfig(privileged_use_threshold=4)
    events = [event(10, "sudo", offset=value) for value in (0, 30, 60)]
    assert detect_privileged_account_usage(events, config) == []


def test_privileged_usage_does_not_correlate_different_accounts():
    events = [
        event(10, "sudo", username="alice", offset=0),
        event(10, "sudo", username="bob", offset=10),
        event(10, "sudo", username="carol", offset=20),
    ]
    assert detect_privileged_account_usage(events) == []


def test_analyzer_runs_both_new_detection_families():
    events = [
        event(2, "auth_success"),
        event(10, "sudo", offset=0),
        event(10, "sudo", offset=30),
        event(10, "sudo", offset=60),
    ]
    _, findings = analyze_events(events)
    assert {item.rule_id for item in findings} == {
        "AUTH-UNUSUAL-HOURS-001",
        "PRIVILEGED-ACCOUNT-USE-001",
    }


@pytest.mark.parametrize(
    "config",
    [
        DetectionConfig(unusual_login_start_hour_utc=-1),
        DetectionConfig(unusual_login_end_hour_utc=24),
        DetectionConfig(unusual_login_start_hour_utc=6, unusual_login_end_hour_utc=6),
        DetectionConfig(privileged_use_threshold=0),
    ],
)
def test_new_configuration_values_are_validated(config):
    with pytest.raises(ValueError):
        detect_unusual_login_hours([], config)
