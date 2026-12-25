"""End-to-end tests for the command-line interface using synthetic logs."""

import json
from pathlib import Path

from typer.testing import CliRunner

from loghunter.cli import app

runner = CliRunner()
SAMPLE_LOG = Path(__file__).parents[1] / "samples" / "auth.log"


def test_analyze_sample_detects_brute_force():
    result = runner.invoke(app, ["analyze", str(SAMPLE_LOG), "--show-ips"])

    assert result.exit_code == 0
    assert "Total parsed events after filters: 6" in result.stdout
    assert "Findings: 1" in result.stdout
    assert "198.51.100.23" in result.stdout
    assert "Overall risk:" in result.stdout


def test_detect_command_reports_brute_force():
    result = runner.invoke(app, ["detect", "brute-force", str(SAMPLE_LOG)])

    assert result.exit_code == 0
    assert "Repeated failed authentication attempts" in result.stdout


def test_report_command_writes_json(tmp_path):
    destination = tmp_path / "nested" / "analysis.json"
    result = runner.invoke(
        app,
        ["report", str(SAMPLE_LOG), "--format", "json", "--output", str(destination)],
    )

    assert result.exit_code == 0
    report = json.loads(destination.read_text(encoding="utf-8"))
    assert report["total_events"] == 6
    assert len(report["findings"]) == 1
    assert report["findings"][0]["risk_score"] > 0
    assert report["risk_assessment"]["risk_level"] in {"low", "medium", "high", "critical"}


def test_analyze_filters_by_source_ip_and_username():
    result = runner.invoke(
        app,
        ["analyze", str(SAMPLE_LOG), "--ip", "198.51.100.23", "--username", "admin"],
    )

    assert result.exit_code == 0
    assert "Total parsed events after filters: 2" in result.stdout


def test_analyze_rejects_invalid_severity():
    result = runner.invoke(
        app,
        ["analyze", str(SAMPLE_LOG), "--severity", "urgent"],
    )

    assert result.exit_code != 0
    assert "--severity must contain" in result.output


def test_analyze_rejects_reversed_time_range():
    result = runner.invoke(
        app,
        [
            "analyze",
            str(SAMPLE_LOG),
            "--since",
            "2026-12-25T12:00:00Z",
            "--until",
            "2026-12-24T12:00:00Z",
        ],
    )

    assert result.exit_code != 0
    assert "--since must be earlier" in result.output


def test_report_includes_applied_filters(tmp_path):
    destination = tmp_path / "filtered.json"
    result = runner.invoke(
        app,
        [
            "report",
            str(SAMPLE_LOG),
            "--ip",
            "198.51.100.23",
            "--output",
            str(destination),
        ],
    )

    assert result.exit_code == 0
    report = json.loads(destination.read_text(encoding="utf-8"))
    assert report["total_events"] == 5
    assert report["filters"]["source_ip"] == "198.51.100.23"
    assert "risk_assessment" in report



def test_monitor_once_from_start_detects_brute_force():
    result = runner.invoke(
        app,
        ["monitor", str(SAMPLE_LOG), "--from-start", "--once"],
    )

    assert result.exit_code == 0
    assert "Monitoring:" in result.stdout
    assert "Repeated failed authentication attempts" in result.stdout
    assert "HIGH" in result.stdout


def test_monitor_rejects_missing_file(tmp_path):
    missing = tmp_path / "missing.log"
    result = runner.invoke(app, ["monitor", str(missing), "--once"])

    assert result.exit_code != 0


def test_monitor_appends_structured_alerts_to_jsonl(tmp_path):
    destination = tmp_path / "alerts" / "monitor.jsonl"
    result = runner.invoke(
        app,
        [
            "monitor",
            str(SAMPLE_LOG),
            "--from-start",
            "--once",
            "--alert-output",
            str(destination),
        ],
    )

    assert result.exit_code == 0
    alerts = [json.loads(line) for line in destination.read_text(encoding="utf-8").splitlines()]
    assert len(alerts) == 1
    assert alerts[0]["schema_version"] == "1.0"
    assert alerts[0]["rule_id"] == "SSH-BRUTE-FORCE-001"
    assert alerts[0]["severity"] == "high"
    assert "Alert saved:" in result.stdout


def test_monitor_minimum_severity_suppresses_lower_alerts(tmp_path):
    destination = tmp_path / "critical-only.jsonl"
    result = runner.invoke(
        app,
        [
            "monitor",
            str(SAMPLE_LOG),
            "--from-start",
            "--once",
            "--alert-output",
            str(destination),
            "--min-severity",
            "critical",
        ],
    )

    assert result.exit_code == 0
    assert not destination.exists()


def test_monitor_rejects_invalid_minimum_severity():
    result = runner.invoke(
        app,
        ["monitor", str(SAMPLE_LOG), "--once", "--min-severity", "urgent"],
    )

    assert result.exit_code != 0
    assert "--min-severity must be" in result.output
