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
    assert "Total parsed events: 6" in result.stdout
    assert "Findings: 1" in result.stdout
    assert "198.51.100.23" in result.stdout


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
