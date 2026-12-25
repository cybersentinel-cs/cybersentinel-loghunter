"""Tests for Linux log parsing and SSH brute-force detection."""

from datetime import datetime, timedelta, timezone

from loghunter.config import DetectionConfig
from loghunter.detector import detect_brute_force
from loghunter.models import LogEvent
from loghunter.parser import parse_file


def test_parse_ssh_failed_login(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec 25 10:00:00 lab-host sshd[123]: Failed password for invalid user "
        "admin from 192.0.2.10 port 51422 ssh2\n",
        encoding="utf-8",
    )
    events = list(parse_file(log))
    assert len(events) == 1
    assert events[0].hostname == "lab-host"
    assert events[0].service == "sshd"
    assert events[0].event_type == "auth_failed"
    assert events[0].username == "admin"
    assert events[0].source_ip == "192.0.2.10"


def test_parse_skips_unrecognized_lines(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("not a syslog record\n", encoding="utf-8")
    assert list(parse_file(log)) == []


def test_detects_repeated_failures_within_window():
    base = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)
    events = [
        LogEvent(base + timedelta(seconds=offset), "host", "sshd", "Failed password",
                 source_ip="198.51.100.7", event_type="auth_failed")
        for offset in (0, 30, 60, 90, 120)
    ]
    findings = detect_brute_force(events, DetectionConfig(5, 300))
    assert len(findings) == 1
    assert findings[0].rule_id == "SSH-BRUTE-FORCE-001"
    assert findings[0].source_ip == "198.51.100.7"
    assert findings[0].event_count == 5


def test_does_not_alert_below_threshold():
    base = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)
    events = [
        LogEvent(base + timedelta(seconds=offset), "host", "sshd", "Failed password",
                 source_ip="198.51.100.8", event_type="auth_failed")
        for offset in (0, 30, 60, 90)
    ]
    assert detect_brute_force(events, DetectionConfig(5, 300)) == []


def test_parse_iso_timestamp_normalizes_offset_to_utc(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "2026-12-25T12:00:00+02:00 lab-host sshd[123]: "
        "Failed password for alice from 192.0.2.10 port 51422 ssh2\n",
        encoding="utf-8",
    )

    events = list(parse_file(log))

    assert len(events) == 1
    assert events[0].timestamp == datetime(2026, 12, 25, 10, 0)
    assert events[0].event_type == "auth_failed"


def test_parse_successful_ssh_authentication(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Dec 25 10:00:00 lab-host sshd[123]: "
        "Accepted publickey for alice from 192.0.2.10 port 51422 ssh2\n",
        encoding="utf-8",
    )

    events = list(parse_file(log))

    assert len(events) == 1
    assert events[0].event_type == "auth_success"
    assert events[0].username == "alice"
    assert events[0].source_ip == "192.0.2.10"


def test_invalid_syslog_date_keeps_event_without_timestamp(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text(
        "Feb 31 10:00:00 lab-host sshd[123]: "
        "Failed password for alice from 192.0.2.10 port 51422 ssh2\n",
        encoding="utf-8",
    )

    events = list(parse_file(log))

    assert len(events) == 1
    assert events[0].timestamp is None
    assert events[0].event_type == "auth_failed"


def test_brute_force_requires_all_failures_inside_time_window():
    base = datetime(2026, 12, 25, 10, 0)
    events = [
        LogEvent(
            base + timedelta(seconds=offset),
            "host",
            "sshd",
            "Failed password",
            source_ip="198.51.100.9",
            event_type="auth_failed",
        )
        for offset in (0, 60, 120, 180, 301)
    ]

    assert detect_brute_force(events, DetectionConfig(5, 300)) == []


def test_brute_force_rejects_non_positive_configuration():
    import pytest

    with pytest.raises(ValueError, match="positive integers"):
        detect_brute_force([], DetectionConfig(0, 300))
