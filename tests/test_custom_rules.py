"""Tests for declarative custom detection rules."""

import json

import pytest

from loghunter.custom_rules import evaluate_custom_rules, load_custom_rules
from loghunter.models import LogEvent


def write_rules(path, rules):
    path.write_text(
        json.dumps({"schema_version": 1, "rules": rules}),
        encoding="utf-8",
    )


def sample_rule(**overrides):
    rule = {
        "rule_id": "CUSTOM-TEST-001",
        "title": "Repeated test events",
        "event_type": "auth_failed",
        "threshold": 3,
        "window_seconds": 300,
        "group_by": "source_ip",
        "severity": "high",
    }
    rule.update(overrides)
    return rule


def make_event(seconds, source_ip="8.8.8.8", event_type="auth_failed"):
    from datetime import datetime, timedelta, timezone

    return LogEvent(
        timestamp=datetime(2026, 12, 25, tzinfo=timezone.utc) + timedelta(seconds=seconds),
        hostname="host",
        service="sshd",
        message="synthetic event",
        source_ip=source_ip,
        username="analyst",
        event_type=event_type,
    )


def test_load_and_evaluate_custom_rule(tmp_path):
    path = tmp_path / "rules.json"
    write_rules(path, [sample_rule()])
    rules = load_custom_rules(path)

    findings = evaluate_custom_rules(
        [make_event(0), make_event(30), make_event(60)],
        rules,
    )

    assert len(findings) == 1
    assert findings[0].rule_id == "CUSTOM-TEST-001"
    assert findings[0].severity == "high"
    assert findings[0].source_ip == "8.8.8.8"
    assert findings[0].event_count == 3


def test_custom_rule_respects_group_and_time_window(tmp_path):
    path = tmp_path / "rules.json"
    write_rules(path, [sample_rule(window_seconds=60)])
    rules = load_custom_rules(path)

    events = [
        make_event(0),
        make_event(30),
        make_event(90),
        make_event(100, source_ip="1.1.1.1"),
    ]
    assert evaluate_custom_rules(events, rules) == []


@pytest.mark.parametrize(
    "overrides",
    [
        {"rule_id": "SSH-BRUTE-FORCE-001"},
        {"threshold": 0},
        {"window_seconds": 86401},
        {"group_by": "message"},
        {"severity": "urgent"},
        {"title": ""},
        {"event_type": ""},
    ],
)
def test_invalid_custom_rule_is_rejected(tmp_path, overrides):
    path = tmp_path / "rules.json"
    write_rules(path, [sample_rule(**overrides)])

    with pytest.raises(ValueError):
        load_custom_rules(path)


def test_duplicate_custom_rule_ids_are_rejected(tmp_path):
    path = tmp_path / "rules.json"
    write_rules(path, [sample_rule(), sample_rule()])

    with pytest.raises(ValueError, match="Duplicate"):
        load_custom_rules(path)


def test_unknown_rule_fields_are_rejected(tmp_path):
    path = tmp_path / "rules.json"
    write_rules(path, [sample_rule(untrusted_python="print(1)")])

    with pytest.raises(ValueError, match="exactly"):
        load_custom_rules(path)


def test_invalid_schema_version_is_rejected(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"schema_version": 2, "rules": []}), encoding="utf-8")

    with pytest.raises(ValueError, match="schema_version 1"):
        load_custom_rules(path)



@pytest.mark.parametrize("overrides", [{"group_by": []}, {"severity": []}])
def test_custom_rule_rejects_non_string_enum_fields(tmp_path, overrides):
    path = tmp_path / "rules.json"
    write_rules(path, [sample_rule(**overrides)])

    with pytest.raises(ValueError):
        load_custom_rules(path)


def test_custom_rule_rejects_control_characters(tmp_path):
    path = tmp_path / "rules.json"
    write_rules(path, [sample_rule(title="Unsafe\nTitle")])

    with pytest.raises(ValueError, match="invalid title"):
        load_custom_rules(path)



def test_boolean_schema_version_is_rejected(tmp_path):
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"schema_version": True, "rules": []}), encoding="utf-8")

    with pytest.raises(ValueError, match="schema_version 1"):
        load_custom_rules(path)
