"""Tests for Linux log parsing and SSH authentication detection."""

from datetime import datetime, timedelta, timezone

import pytest

from loghunter.config import DetectionConfig
from loghunter.detector import (
    detect_brute_force,
    detect_distributed_brute_force,
    detect_success_after_failures,
    detect_username_targeting,
)
from loghunter.models import LogEvent
from loghunter.parser import parse_file, parse_line


def make_event(offset, event_type, source_ip="198.51.100.7", username="alice"):
    base = datetime(2026, 12, 25, 10, 0, tzinfo=timezone.utc)
    return LogEvent(
        base + timedelta(seconds=offset),
        "host",
        "sshd",
        event_type,
        source_ip=source_ip,
        username=username,
        event_type=event_type,
    )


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
    events = [make_event(offset, "auth_failed") for offset in (0, 30, 60, 90, 120)]
    findings = detect_brute_force(events, DetectionConfig(5, 300))
    assert len(findings) == 1
    assert findings[0].rule_id == "SSH-BRUTE-FORCE-001"
    assert findings[0].source_ip == "198.51.100.7"
    assert findings[0].event_count == 5


def test_does_not_alert_below_threshold():
    events = [make_event(offset, "auth_failed") for offset in (0, 30, 60, 90)]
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
    events = [
        make_event(offset, "auth_failed", "198.51.100.9")
        for offset in (0, 60, 120, 180, 301)
    ]
    assert detect_brute_force(events, DetectionConfig(5, 300)) == []


def test_brute_force_rejects_non_positive_configuration():
    with pytest.raises(ValueError, match="positive integers"):
        detect_brute_force([], DetectionConfig(0, 300))


def test_username_targeting_correlates_failures_across_source_ips():
    events = [
        make_event(0, "auth_failed", "198.51.100.1"),
        make_event(20, "auth_failed", "198.51.100.2"),
        make_event(40, "auth_failed", "198.51.100.3"),
        make_event(60, "auth_failed", "198.51.100.4"),
        make_event(80, "auth_failed", "198.51.100.5"),
    ]
    findings = detect_username_targeting(events)
    assert len(findings) == 1
    assert findings[0].rule_id == "SSH-BRUTE-FORCE-002"
    assert findings[0].source_ip is None
    assert findings[0].event_count == 5


def test_success_after_failures_requires_same_ip_and_username():
    events = [
        make_event(0, "auth_failed"),
        make_event(10, "auth_failed"),
        make_event(20, "auth_failed"),
        make_event(30, "auth_success"),
    ]
    findings = detect_success_after_failures(events)
    assert len(findings) == 1
    assert findings[0].rule_id == "SSH-AUTH-SUCCESS-AFTER-FAILURES-001"
    assert findings[0].event_count == 4


def test_success_after_failures_does_not_correlate_different_ip():
    events = [
        make_event(0, "auth_failed"),
        make_event(10, "auth_failed"),
        make_event(20, "auth_failed"),
        make_event(30, "auth_success", "198.51.100.99"),
    ]
    assert detect_success_after_failures(events) == []


def test_distributed_brute_force_requires_multiple_source_ips():
    events = [
        make_event(0, "auth_failed", "198.51.100.1"),
        make_event(10, "auth_failed", "198.51.100.2"),
        make_event(20, "auth_failed", "198.51.100.3"),
        make_event(30, "auth_failed", "198.51.100.1"),
        make_event(40, "auth_failed", "198.51.100.2"),
        make_event(50, "auth_failed", "198.51.100.3"),
        make_event(60, "auth_failed", "198.51.100.1"),
        make_event(70, "auth_failed", "198.51.100.2"),
        make_event(80, "auth_failed", "198.51.100.3"),
        make_event(90, "auth_failed", "198.51.100.1"),
    ]
    findings = detect_distributed_brute_force(events)
    assert len(findings) == 1
    assert findings[0].rule_id == "SSH-DISTRIBUTED-BRUTE-FORCE-001"
    assert findings[0].event_count == 10


def test_distributed_brute_force_does_not_alert_for_one_source_ip():
    events = [
        make_event(offset, "auth_failed")
        for offset in range(0, 100, 10)
    ]
    assert detect_distributed_brute_force(events) == []



def test_success_after_failures_expires_old_attempts():
    events = [
        make_event(0, "auth_failed"),
        make_event(10, "auth_failed"),
        make_event(20, "auth_failed"),
        make_event(321, "auth_success"),
    ]
    assert detect_success_after_failures(events) == []


def test_distributed_brute_force_ignores_attempts_outside_window():
    events = [
        make_event(0, "auth_failed", "198.51.100.1"),
        make_event(1, "auth_failed", "198.51.100.2"),
        make_event(2, "auth_failed", "198.51.100.3"),
        make_event(3, "auth_failed", "198.51.100.1"),
        make_event(4, "auth_failed", "198.51.100.2"),
        make_event(5, "auth_failed", "198.51.100.3"),
        make_event(6, "auth_failed", "198.51.100.1"),
        make_event(7, "auth_failed", "198.51.100.2"),
        make_event(8, "auth_failed", "198.51.100.3"),
        make_event(301, "auth_failed", "198.51.100.1"),
    ]
    assert detect_distributed_brute_force(events) == []


def test_detection_rejects_non_integer_thresholds():
    with pytest.raises(ValueError, match="positive integers"):
        detect_brute_force([], DetectionConfig(5, 300, username_failed_login_threshold=2.5))



def test_parse_line_returns_normalized_event():
    event = parse_line(
        "Dec 25 10:00:00 lab-host sshd[123]: Failed password for alice "
        "from 192.0.2.10 port 51422 ssh2",
        "auth.log",
    )

    assert event is not None
    assert event.event_type == "auth_failed"
    assert event.username == "alice"
    assert event.source_ip == "192.0.2.10"
    assert event.source_file == "auth.log"


def test_parse_line_returns_none_for_unrecognized_record():
    assert parse_line("unrecognized input") is None


def test_parse_pam_authentication_failure_with_rhost_and_user_fields():
    event = parse_line(
        "Dec 25 10:00:00 debian-host sshd[321]: "
        "pam_unix(sshd:auth): authentication failure; "
        "logname= uid=0 euid=0 tty=ssh ruser= rhost=192.0.2.44 user=alice"
    )

    assert event is not None
    assert event.event_type == "auth_failed"
    assert event.username == "alice"
    assert event.source_ip == "192.0.2.44"


def test_parse_sudo_service_event():
    event = parse_line(
        "Dec 25 10:00:00 ubuntu-host sudo[321]: alice : TTY=pts/0 ; "
        "PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id"
    )

    assert event is not None
    assert event.service == "sudo"
    assert event.event_type == "sudo"
    assert event.username == "alice"
