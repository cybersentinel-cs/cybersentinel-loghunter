"""Command-line interface for CyberSentinel LogHunter."""

from datetime import datetime, timezone
import time
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from loghunter import __version__
from loghunter.analyzer import analyze_events
from loghunter.custom_rules import load_custom_rules
from loghunter.threat_intel import load_ip_reputation_feed
from loghunter.behavioral import load_behavioral_baseline, write_behavioral_baseline
from loghunter.mitre import ATTACK_METADATA_SNAPSHOT, TECHNIQUES
from loghunter.alerting import append_jsonl_alert, build_alert, meets_minimum_severity
from loghunter.models import Finding, LogEvent
from loghunter.parser import parse_file, parse_line
from loghunter.windows_parser import WindowsEventLogError
from loghunter.risk import risk_level, score_finding
from loghunter.reporter import write_report\nfrom loghunter.integration import to_integration_report

app = typer.Typer(
    name="cs-loghunter",
    help="Analyze security logs locally and identify suspicious activity.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()
VALID_SEVERITIES = {"low", "medium", "high", "critical"}


def _version_callback(value: bool) -> bool:
    """Print the package version and exit when --version is supplied."""
    if value:
        console.print(f"CyberSentinel LogHunter {__version__}")
        raise typer.Exit()
    return value


def _load_events(file: Path) -> list[LogEvent]:
    if not file.is_file():
        raise typer.BadParameter(f"Log file does not exist: {file}")
    try:
        return list(parse_file(file))
    except (OSError, WindowsEventLogError) as exc:
        raise typer.BadParameter(f"Could not read log file: {exc}") from exc


def _parse_datetime(value: str | None, option_name: str) -> datetime | None:
    """Parse an ISO-8601 boundary and normalize it to UTC-naive."""
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise typer.BadParameter(
            f"{option_name} must be an ISO-8601 datetime, for example 2026-12-25T10:00:00Z."
        ) from exc
    if parsed.tzinfo is not None:
        parsed = parsed.astimezone(timezone.utc).replace(tzinfo=None)
    return parsed


def _filter_events(
    events: list[LogEvent],
    since: datetime | None,
    until: datetime | None,
    username: str | None,
    source_ip: str | None,
) -> list[LogEvent]:
    """Apply event-level investigation filters before analysis."""
    if since and until and since > until:
        console.print("[red]Error: --since must be earlier than or equal to --until.[/red]")
        raise typer.Exit(2)
    return [
        event
        for event in events
        if (since is None or (event.timestamp is not None and event.timestamp >= since))
        and (until is None or (event.timestamp is not None and event.timestamp <= until))
        and (username is None or event.username == username)
        and (source_ip is None or event.source_ip == source_ip)
    ]


def _filter_severities(findings: list[Finding], severity: str | None) -> list[Finding]:
    """Keep findings matching a comma-separated severity selection."""
    if severity is None:
        return findings
    selected = {item.strip().lower() for item in severity.split(",") if item.strip()}
    if not selected or not selected <= VALID_SEVERITIES:
        choices = ", ".join(sorted(VALID_SEVERITIES))
        console.print(f"[red]Error: --severity must contain one or more of: {choices}.[/red]")
        raise typer.Exit(2)
    return [finding for finding in findings if finding.severity.lower() in selected]


def _finding_dict(finding: Finding) -> dict[str, object]:
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "title": finding.title,
        "description": finding.description,
        "source_ip": finding.source_ip,
        "event_count": finding.event_count,
        "mitre_attack": [
            {"technique_id": technique_id, **TECHNIQUES[technique_id]}
            for technique_id in finding.mitre_techniques
        ],
        **score_finding(finding),
    }


def _overall_risk(findings: list[Finding]) -> dict[str, int | str]:
    """Summarize the highest individual finding score without double-counting."""
    if not findings:
        return {"risk_score": 0, "risk_level": "low"}
    highest = max(score_finding(item)["risk_score"] for item in findings)
    return {"risk_score": highest, "risk_level": risk_level(highest)}


def _report_data(
    file: Path,
    since: str | None = None,
    until: str | None = None,
    username: str | None = None,
    source_ip: str | None = None,
    severity: str | None = None,
    rules_file: Path | None = None,
    ip_reputation_feed: Path | None = None,
    baseline_file: Path | None = None,
) -> dict[str, object]:
    events = _load_events(file)
    try:
        custom_rules = load_custom_rules(rules_file) if rules_file else None
        ip_intel = load_ip_reputation_feed(ip_reputation_feed) if ip_reputation_feed else None
        behavioral_baseline = load_behavioral_baseline(baseline_file) if baseline_file else None
    except ValueError as exc:
        raise typer.BadParameter(str(exc)) from exc
    filtered = _filter_events(
        events,
        _parse_datetime(since, "--since"),
        _parse_datetime(until, "--until"),
        username,
        source_ip,
    )
    summary, findings = analyze_events(
        filtered, custom_rules=custom_rules, ip_intel=ip_intel,
        behavioral_baseline=behavioral_baseline,
    )
    findings = _filter_severities(findings, severity)
    return {
        "report_schema_version": "1.0",
        "report_type": "log_analysis",
        "tool": "CyberSentinel LogHunter",
        "version": __version__,
        "mitre_attack_metadata_snapshot": ATTACK_METADATA_SNAPSHOT,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_file": str(file),
        "total_events": len(filtered),
        "summary": summary,
        "findings": [_finding_dict(item) for item in findings],
        "risk_assessment": _overall_risk(findings),
        "filters": {
            "since": since,
            "until": until,
            "username": username,
            "source_ip": source_ip,
            "severity": severity,
            "rules_file": str(rules_file) if rules_file else None,
            "ip_reputation_feed": str(ip_reputation_feed) if ip_reputation_feed else None,
            "baseline_file": str(baseline_file) if baseline_file else None,
        },
    }


@app.callback()
def main(
    version: bool = typer.Option(
        False,
        "--version",
        callback=_version_callback,
        is_eager=True,
        help="Show the installed version and exit.",
    ),
) -> None:
    """CyberSentinel LogHunter command-line entry point."""


@app.command()
def analyze(
    file: Path = typer.Argument(..., exists=True, readable=True, help="Log file to analyze."),
    show_ips: bool = typer.Option(False, "--show-ips", help="Display source IP addresses."),
    since: str | None = typer.Option(
        None, "--since", help="Include events at or after this ISO-8601 datetime."
    ),
    until: str | None = typer.Option(
        None, "--until", help="Include events at or before this ISO-8601 datetime."
    ),
    username: str | None = typer.Option(None, "--username", help="Filter by exact username."),
    source_ip: str | None = typer.Option(
        None, "--ip", help="Filter by exact source IP address."
    ),
    severity: str | None = typer.Option(
        None, "--severity", help="Filter findings: low,medium,high,critical."
    ),
    rules_file: Path | None = typer.Option(
        None, "--rules-file", help="Load validated custom rules from JSON."
    ),
    ip_reputation_feed: Path | None = typer.Option(
        None, "--ip-reputation-feed", help="Opt in to a local IP intelligence JSON feed."
    ),
    baseline_file: Path | None = typer.Option(
        None, "--baseline-file", help="Use a trusted local account behavior baseline JSON."
    ),
) -> None:
    """Analyze logs with optional filters, custom rules, intelligence, and behavior baseline."""
    data = _report_data(
        file, since, until, username, source_ip, severity, rules_file,
        ip_reputation_feed, baseline_file
    )
    console.print(f"[bold]Analyzed:[/bold] {file}")
    console.print(f"Total parsed events after filters: {data['total_events']}")
    assessment = data["risk_assessment"]
    console.print(
        f"[bold]Overall risk:[/bold] {assessment['risk_level'].upper()} "
        f"({assessment['risk_score']}/100)"
    )
    table = Table(title="Event summary")
    table.add_column("Event type")
    table.add_column("Count", justify="right")
    for event_type, count in sorted(data["summary"].items()):
        table.add_row(event_type, str(count))
    console.print(table)
    findings = data["findings"]
    if findings:
        console.print(f"[bold red]Findings: {len(findings)}[/bold red]")
        for finding in findings:
            source = finding["source_ip"] if show_ips else "hidden (use --show-ips)"
            console.print(
                f"[red][{finding['severity'].upper()}][/red] "
                f"[{finding['risk_level'].upper()} {finding['risk_score']}/100] "
                f"{finding['title']} — {source}"
            )
    else:
        console.print("[green]No configured detection rule was triggered.[/green]")


@app.command()
def baseline(
    file: Path = typer.Argument(
        ..., exists=True, readable=True, help="Trusted historical log file."
    ),
    output: Path = typer.Option(Path("config/behavior-baseline.json"), "--output", "-o"),
) -> None:
    """Build a local account source-IP baseline from trusted historical logons."""
    events = _load_events(file)
    try:
        write_behavioral_baseline(events, output)
    except (OSError, ValueError) as exc:
        raise typer.BadParameter(str(exc)) from exc
    console.print(f"[green]Behavior baseline written to:[/green] {output}")
    console.print("[yellow]Review the baseline and protect it as sensitive security data.[/yellow]")


@app.command()
def detect(
    rule: str = typer.Argument(..., help="Detection rule: brute-force."),
    file: Path = typer.Argument(..., exists=True, readable=True, help="Log file to inspect."),
) -> None:
    """Run a detection rule against a log file."""
    if rule.lower() not in {"brute-force", "bruteforce"}:
        raise typer.BadParameter("Unknown rule. Available rule: brute-force.")
    findings = _report_data(file)["findings"]
    if not findings:
        console.print("[green]No brute-force pattern detected.[/green]")
        return
    for finding in findings:
        console.print(
            f"[red][{finding['severity'].upper()}][/red] "
            f"[{finding['risk_level'].upper()} {finding['risk_score']}/100] "
            f"{finding['title']}: {finding['description']}"
        )


@app.command()
def report(
    file: Path = typer.Argument(..., exists=True, readable=True, help="Log file to analyze."),
    format: str = typer.Option("json", "--format", help="Report format: json, csv, or txt."),
    output: Path = typer.Option(Path("reports/loghunter-report.json"), "--output", "-o"),
    since: str | None = typer.Option(
        None, "--since", help="Include events at or after this ISO-8601 datetime."
    ),
    until: str | None = typer.Option(
        None, "--until", help="Include events at or before this ISO-8601 datetime."
    ),
    username: str | None = typer.Option(None, "--username", help="Filter by exact username."),
    source_ip: str | None = typer.Option(
        None, "--ip", help="Filter by exact source IP address."
    ),
    severity: str | None = typer.Option(
        None, "--severity", help="Filter findings: low,medium,high,critical."
    ),
    rules_file: Path | None = typer.Option(
        None, "--rules-file", help="Load validated custom rules from JSON."
    ),
    ip_reputation_feed: Path | None = typer.Option(
        None, "--ip-reputation-feed", help="Opt in to a local IP intelligence JSON feed."
    ),
    baseline_file: Path | None = typer.Option(
        None, "--baseline-file", help="Use a trusted local account behavior baseline JSON."
    ),
    integration_output: Path | None = typer.Option(
        None, "--integration-output",
        help="Write an additional normalized suite integration JSON report.",
    ),
    case_id: str | None = typer.Option(
        None, "--case-id", help="Optional analyst-assigned case identifier for integration export."
    ),
) -> None:
    """Generate a filtered report with optional custom rules, intelligence, and baseline."""
    selected_format = format.lower()
    if selected_format not in {"json", "csv", "txt"}:
        raise typer.BadParameter("Format must be json, csv, or txt.")
    if case_id and not integration_output:
        raise typer.BadParameter("--case-id requires --integration-output.")
    if integration_output is not None:
        integration_path = integration_output.resolve()
        if integration_path in {file.resolve(), output.resolve()}:
            raise typer.BadParameter(
                "Integration output must differ from the source log and native report."
            )
    data = _report_data(
        file, since, until, username, source_ip, severity, rules_file,
        ip_reputation_feed, baseline_file
    )
    destination = output
    if output == Path("reports/loghunter-report.json") and selected_format != "json":
        destination = output.with_suffix(f".{selected_format}")
    write_report(data, destination, selected_format)
    console.print(f"[green]Report written to:[/green] {destination}")
    if integration_output is not None:
        normalized = to_integration_report(data, case_id=case_id)
        write_report(normalized, integration_output, "json")
        console.print(f"[green]Integration report written to:[/green] {integration_output}")


@app.command()
def monitor(
    file: Path = typer.Argument(..., exists=True, readable=True, help="Log file to follow."),
    interval: float = typer.Option(
        1.0, "--interval", min=0.1, help="Polling interval in seconds (minimum 0.1)."
    ),
    from_start: bool = typer.Option(
        False, "--from-start", help="Analyze existing records before following new ones."
    ),
    once: bool = typer.Option(
        False, "--once", help="Process currently available records and exit."
    ),
    alert_output: Path | None = typer.Option(
        None, "--alert-output", help="Append new alerts to this JSONL file."
    ),
    min_severity: str = typer.Option(
        "low", "--min-severity",
        help="Minimum alert severity: low, medium, high, or critical."
    ),
) -> None:
    """Follow a local log file and analyze appended authentication events."""
    from collections import deque

    if not file.is_file():
        raise typer.BadParameter(f"Log file does not exist: {file}")
    min_severity = min_severity.lower()
    if min_severity not in VALID_SEVERITIES:
        raise typer.BadParameter("--min-severity must be low, medium, high, or critical.")

    console.print(f"[bold]Monitoring:[/bold] {file}")
    if alert_output is not None:
        console.print(f"[dim]JSONL alerts: {alert_output} (minimum: {min_severity})[/dim]")
    console.print(
        "[dim]Reading from beginning.[/dim]"
        if from_start
        else "[dim]Waiting for new records at end of file.[/dim]"
    )
    handle = file.open("r", encoding="utf-8", errors="replace")
    if not from_start:
        handle.seek(0, 2)
    identity = (file.stat().st_dev, file.stat().st_ino)
    recent_events = deque(maxlen=10000)
    reported_counts: dict[tuple[str, str | None, str], int] = {}

    try:
        while True:
            try:
                current_stat = file.stat()
            except FileNotFoundError:
                if once:
                    break
                time.sleep(interval)
                continue

            current_identity = (current_stat.st_dev, current_stat.st_ino)
            if current_identity != identity:
                handle.close()
                handle = file.open("r", encoding="utf-8", errors="replace")
                identity = current_identity
                console.print(
                    "[yellow]Log rotation detected; following replacement file.[/yellow]"
                )
            elif current_stat.st_size < handle.tell():
                handle.seek(0)
                console.print(
                    "[yellow]Log truncation detected; reading from beginning.[/yellow]"
                )

            processed = False
            for raw in handle:
                processed = True
                event = parse_line(raw.rstrip("\r\n"), str(file))
                if event is None:
                    continue
                recent_events.append(event)
                console.print(f"[dim]{event.event_type}[/dim] {event.message}")
                _, findings = analyze_events(recent_events)
                active_keys = {
                    (finding.rule_id, finding.source_ip, finding.title)
                    for finding in findings
                }
                for previous_key in list(reported_counts):
                    if previous_key not in active_keys:
                        del reported_counts[previous_key]

                for finding in findings:
                    key = (finding.rule_id, finding.source_ip, finding.title)
                    if key in reported_counts:
                        continue
                    reported_counts[key] = finding.event_count
                    if not meets_minimum_severity(finding.severity.lower(), min_severity):
                        continue
                    alert = build_alert(finding, str(file))
                    if alert_output is not None:
                        try:
                            append_jsonl_alert(alert, alert_output)
                        except OSError as exc:
                            console.print(f"[red]Could not write alert output: {exc}[/red]")
                            raise typer.Exit(2) from exc
                    console.print(
                        f"[red][{alert['severity'].upper()}][/red] "
                        f"[{alert['risk_level'].upper()} {alert['risk_score']}/100] "
                        f"{alert['title']}: {alert['description']}"
                    )
                    if alert_output is not None:
                        console.print(f"[dim]Alert saved: {alert['alert_id']}[/dim]")

            if once:
                break
            if not processed:
                time.sleep(interval)
    except KeyboardInterrupt:
        console.print("\n[yellow]Monitoring stopped by user.[/yellow]")
    finally:
        handle.close()


if __name__ == "__main__":
    app()
