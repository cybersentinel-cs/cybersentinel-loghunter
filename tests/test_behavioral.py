import json
from datetime import datetime
from pathlib import Path

import pytest

from loghunter.behavioral import (
    build_behavioral_baseline,
    detect_behavioral_anomalies,
    load_behavioral_baseline,
    write_behavioral_baseline,
)
from loghunter.models import LogEvent


def event(username="alice", ip="192.0.2.10", kind="auth_success"):
    return LogEvent(
        timestamp=datetime(2026, 1, 1, 12, 0), hostname="host", service="sshd",
        message="synthetic", source_ip=ip, username=username, event_type=kind,
    )


def test_build_and_detect_new_source_ip(tmp_path: Path):
    historical = [event(), event(), event(ip="192.0.2.11")]
    output = tmp_path / "baseline.json"
    write_behavioral_baseline(historical, output)
    baseline = load_behavioral_baseline(output)
    findings = detect_behavioral_anomalies(
        [event(ip="198.51.100.20"), event(ip="198.51.100.20")], baseline
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "BEHAVIOR-NEW-SOURCE-IP-001"
    assert findings[0].event_count == 2


def test_baseline_requires_minimum_history():
    with pytest.raises(ValueError, match="minimum: 3"):
        build_behavioral_baseline([event(), event()])


def test_unknown_account_is_not_flagged():
    baseline = build_behavioral_baseline([event(), event(), event()])
    assert detect_behavioral_anomalies([event(username="bob")], baseline) == []


def test_invalid_baseline_schema_rejected(tmp_path: Path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"schema_version": True}), encoding="utf-8")
    with pytest.raises(ValueError, match="required schema fields"):
        load_behavioral_baseline(path)


def test_failed_logons_do_not_enter_baseline():
    with pytest.raises(ValueError, match="minimum: 3"):
        build_behavioral_baseline([event(kind="auth_failed")] * 5)


def test_accounts_without_source_ip_are_excluded_from_baseline():
    no_ip = event(ip=None)
    with pytest.raises(ValueError, match="source IP data"):
        build_behavioral_baseline([no_ip, no_ip, no_ip])
