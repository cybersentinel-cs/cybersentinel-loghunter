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
    assert report["report_schema_version"] == "1.0"
    assert report["report_type"] == "log_analysis"
    assert report["tool"] == "CyberSentinel LogHunter"
    assert report["generated_at"]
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

    assert result.exit_code == 2



def test_analyze_accepts_custom_rules_file(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Dec 25 10:00:00 host sshd[1]: Failed password for alice from 8.8.8.8 port 50001 ssh2\n"
        "Dec 25 10:00:10 host sshd[2]: Failed password for alice from 8.8.8.8 port 50002 ssh2\n",
        encoding="utf-8",
    )
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "rules": [
                    {
                        "rule_id": "CUSTOM-CLI-001",
                        "title": "Custom SSH failure rule",
                        "event_type": "auth_failed",
                        "threshold": 2,
                        "window_seconds": 60,
                        "group_by": "source_ip",
                        "severity": "high",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )

    result = runner.invoke(
        app,
        ["analyze", str(log_file), "--rules-file", str(rules_file)],
    )

    assert result.exit_code == 0
    assert "Custom SSH failure rule" in result.stdout


def test_report_accepts_local_ip_reputation_feed(tmp_path):
    log_file = tmp_path / "auth.log"
    log_file.write_text(
        "Dec 25 10:00:00 host sshd[1]: Failed password for alice from 8.8.8.8 port 50001 ssh2\n",
        encoding="utf-8",
    )
    feed_file = tmp_path / "feed.json"
    feed_file.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "source": "CLI Test Feed",
                "indicators": [
                    {"ip": "8.8.8.8", "confidence": 90, "tags": ["test-indicator"]}
                ],
            }
        ),
        encoding="utf-8",
    )
    destination = tmp_path / "intel-report.json"

    result = runner.invoke(
        app,
        [
            "report",
            str(log_file),
            "--ip-reputation-feed",
            str(feed_file),
            "--output",
            str(destination),
        ],
    )

    assert result.exit_code == 0
    report = json.loads(destination.read_text(encoding="utf-8"))
    intel = [
        finding
        for finding in report["findings"]
        if finding["rule_id"] == "THREAT-INTEL-IP-MATCH-001"
    ]
    assert len(intel) == 1
    assert "CLI Test Feed" in intel[0]["description"]


def test_analyze_rejects_invalid_custom_rules_file(tmp_path):
    rules_file = tmp_path / "invalid.json"
    rules_file.write_text("{not-json", encoding="utf-8")

    result = runner.invoke(
        app,
        ["analyze", str(SAMPLE_LOG), "--rules-file", str(rules_file)],
    )

    assert result.exit_code != 0
    assert "Could not load custom rules" in result.output



def test_baseline_command_and_behavioral_detection(tmp_path):
    historical = tmp_path / "history.log"
    historical.write_text(
        "Dec 25 10:00:00 host sshd[1]: Accepted publickey for alice from 8.8.8.8 port 50001 ssh2\n"
        "Dec 25 10:01:00 host sshd[2]: Accepted publickey for alice from 8.8.8.8 port 50002 ssh2\n"
        "Dec 25 10:02:00 host sshd[3]: Accepted publickey for alice from 8.8.8.8 port 50003 ssh2\n",
        encoding="utf-8",
    )
    baseline = tmp_path / "baseline.json"
    built = runner.invoke(app, ["baseline", str(historical), "--output", str(baseline)])
    assert built.exit_code == 0
    assert baseline.exists()

    current = tmp_path / "current.log"
    current.write_text(
        "Dec 25 11:00:00 host sshd[4]: Accepted publickey for alice from 1.1.1.1 port 50004 ssh2\n",
        encoding="utf-8",
    )
    result = runner.invoke(app, ["analyze", str(current), "--baseline-file", str(baseline)])
    assert result.exit_code == 0
    assert "unobserved account source IP" in result.stdout


def test_report_contains_mitre_attack_metadata(tmp_path):
    destination = tmp_path / "attack.json"
    result = runner.invoke(
        app, ["report", str(SAMPLE_LOG), "--output", str(destination)]
    )
    assert result.exit_code == 0
    report = json.loads(destination.read_text(encoding="utf-8"))
    brute_force = next(
        finding for finding in report["findings"]
        if finding["rule_id"] == "SSH-BRUTE-FORCE-001"
    )
    assert brute_force["mitre_attack"][0]["technique_id"] == "T1110"
    assert brute_force["mitre_attack"][0]["name"] == "Brute Force"
    assert report["mitre_attack_metadata_snapshot"]


def test_csv_report_serializes_mitre_attack_metadata(tmp_path):
    destination = tmp_path / "attack.csv"
    result = runner.invoke(
        app,
        ["report", str(SAMPLE_LOG), "--format", "csv", "--output", str(destination)],
    )
    assert result.exit_code == 0
    assert "mitre_attack" in destination.read_text(encoding="utf-8")


def test_report_accepts_behavioral_baseline(tmp_path):
    log_file = tmp_path / "current.log"
    log_file.write_text(
        "Dec 25 11:00:00 host sshd[4]: Accepted publickey for alice from 1.1.1.1 port 50004 ssh2\n",
        encoding="utf-8",
    )
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(
        json.dumps({
            "schema_version": 1,
            "generated_at": "2026-12-25T00:00:00+00:00",
            "minimum_events": 3,
            "accounts": {
                "alice": {"successful_logins": 3, "source_ips": ["8.8.8.8"]}
            },
        }),
        encoding="utf-8",
    )
    destination = tmp_path / "behavior.json"
    result = runner.invoke(
        app,
        [
            "report", str(log_file), "--baseline-file", str(baseline_file),
            "--output", str(destination),
        ],
    )
    assert result.exit_code == 0
    report = json.loads(destination.read_text(encoding="utf-8"))
    assert any(
        item["rule_id"] == "BEHAVIOR-NEW-SOURCE-IP-001"
        for item in report["findings"]
    )



def test_report_writes_opt_in_integration_export_without_changing_native_report(tmp_path):
    native_path = tmp_path / "native.json"
    integration_path = tmp_path / "integration.json"
    result = runner.invoke(
        app,
        [
            "report", str(SAMPLE_LOG), "--output", str(native_path),
            "--integration-output", str(integration_path), "--case-id", "CASE-LOG-001",
        ],
    )
    assert result.exit_code == 0
    native = json.loads(native_path.read_text(encoding="utf-8"))
    integration = json.loads(integration_path.read_text(encoding="utf-8"))
    assert native["report_schema_version"] == "1.0"
    assert "schema_version" not in native
    assert integration["schema_version"] == "1.0"
    assert integration["report_type"] == "log_analysis"
    assert integration["tool"] == "CyberSentinel LogHunter"
    assert integration["case_id"] == "CASE-LOG-001"
    assert integration["summary"]["total_events"] == native["total_events"]
    assert integration["findings"][0]["rule_id"] == native["findings"][0]["rule_id"]
    assert integration["findings"][0]["severity"] == native["findings"][0]["severity"]
    assert integration["findings"][0]["mitre_attack"] == ["T1110"]
    assert integration["artifacts"] == [{"reference": "auth.log", "role": "source"}]
    assert integration["findings"][0]["evidence_refs"] == ["auth.log"]


def test_report_requires_integration_output_when_case_id_is_set():
    result = runner.invoke(app, ["report", str(SAMPLE_LOG), "--case-id", "CASE-001"])
    assert result.exit_code != 0
    assert "--case-id requires --integration-output" in result.output


def test_report_rejects_integration_output_overwriting_native_or_source(tmp_path):
    native_path = tmp_path / "native.json"
    same_native = runner.invoke(
        app,
        [
            "report", str(SAMPLE_LOG), "--output", str(native_path),
            "--integration-output", str(native_path),
        ],
    )
    assert same_native.exit_code != 0
    assert "Integration output must differ" in same_native.output

    same_source = runner.invoke(
        app,
        ["report", str(SAMPLE_LOG), "--integration-output", str(SAMPLE_LOG)],
    )
    assert same_source.exit_code != 0
    assert "Integration output must differ" in same_source.output
