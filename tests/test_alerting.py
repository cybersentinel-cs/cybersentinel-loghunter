"""Tests for structured alerts and JSONL persistence."""

import json

import pytest

from loghunter.alerting import (
    append_jsonl_alert,
    build_alert,
    meets_minimum_severity,
)
from loghunter.models import Finding


@pytest.fixture
def finding():
    return Finding(
        rule_id="SSH-BRUTE-FORCE-001",
        severity="high",
        title="Repeated failed authentication attempts",
        description="Five failed attempts from one source.",
        source_ip="198.51.100.23",
        event_count=5,
    )


def test_build_alert_includes_schema_and_risk_fields(finding):
    alert = build_alert(finding, "/var/log/auth.log")

    assert alert["schema_version"] == "1.0"
    assert len(alert["alert_id"]) == 24
    assert alert["rule_id"] == finding.rule_id
    assert alert["severity"] == "high"
    assert alert["risk_score"] > 0
    assert alert["source_file"] == "/var/log/auth.log"
    assert alert["status"] == "new"


def test_alert_ids_are_unique_for_separate_alert_instances(finding):
    first = build_alert(finding, "auth.log")
    second = build_alert(finding, "auth.log")

    assert first["alert_id"] != second["alert_id"]


@pytest.mark.parametrize(
    ("severity", "minimum", "expected"),
    [
        ("low", "low", True),
        ("medium", "low", True),
        ("high", "medium", True),
        ("critical", "critical", True),
        ("low", "medium", False),
        ("medium", "high", False),
    ],
)
def test_minimum_severity_filter(severity, minimum, expected):
    assert meets_minimum_severity(severity, minimum) is expected


def test_minimum_severity_rejects_unknown_values():
    with pytest.raises(ValueError, match="Unsupported minimum severity"):
        meets_minimum_severity("high", "urgent")


def test_jsonl_writer_appends_without_overwriting(tmp_path):
    destination = tmp_path / "nested" / "alerts.jsonl"
    first = {"alert_id": "first", "title": "First alert"}
    second = {"alert_id": "second", "title": "Second alert"}

    append_jsonl_alert(first, destination)
    append_jsonl_alert(second, destination)

    records = [
        json.loads(line)
        for line in destination.read_text(encoding="utf-8").splitlines()
    ]
    assert records == [first, second]


def test_jsonl_writer_propagates_filesystem_errors(tmp_path):
    destination = tmp_path / "a-file"
    destination.write_text("not a directory", encoding="utf-8")

    with pytest.raises(OSError):
        append_jsonl_alert({"alert_id": "test"}, destination / "alerts.jsonl")
