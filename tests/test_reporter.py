"""Tests for JSON, CSV, and text report generation."""

import csv
import json

import pytest

from loghunter.reporter import write_report


@pytest.fixture
def report_data():
    return {
        "summary": {"auth_failed": 5, "auth_success": 1},
        "findings": [
            {
                "rule_id": "SSH-BRUTE-FORCE-001",
                "severity": "high",
                "title": "Possible SSH brute-force activity",
                "description": "Five failed logins from one source.",
                "source_ip": "198.51.100.23",
                "event_count": 5,
            }
        ],
    }


def test_write_json_report_creates_parent_directory(tmp_path, report_data):
    destination = tmp_path / "nested" / "report.json"

    write_report(report_data, destination, "json")

    loaded = json.loads(destination.read_text(encoding="utf-8"))
    assert loaded == report_data


def test_write_csv_report_writes_findings(tmp_path, report_data):
    destination = tmp_path / "report.csv"

    write_report(report_data, destination, "csv")

    with destination.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 1
    assert rows[0]["rule_id"] == "SSH-BRUTE-FORCE-001"
    assert rows[0]["source_ip"] == "198.51.100.23"


def test_write_text_report_includes_summary_and_findings(tmp_path, report_data):
    destination = tmp_path / "report.txt"

    write_report(report_data, destination, "txt")

    content = destination.read_text(encoding="utf-8")
    assert "auth_failed: 5" in content
    assert "Findings: 1" in content
    assert "198.51.100.23" in content


def test_write_report_rejects_unsupported_format(tmp_path, report_data):
    with pytest.raises(ValueError, match="Unsupported report format"):
        write_report(report_data, tmp_path / "report.xml", "xml")
