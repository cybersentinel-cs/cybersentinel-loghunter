"""Command-line interface for CyberSentinel LogHunter."""

from datetime import datetime, timezone
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from loghunter import __version__
from loghunter.analyzer import analyze_events
from loghunter.models import Finding, LogEvent
from loghunter.parser import parse_file
from loghunter.risk import risk_level, score_finding
from loghunter.reporter import write_report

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
    except OSError as exc:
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
) -> dict[str, object]:
    events = _load_events(file)
    filtered = _filter_events(
        events,
        _parse_datetime(since, "--since"),
        _parse_datetime(until, "--until"),
        username,
        source_ip,
    )
    summary, findings = analyze_events(filtered)
    findings = _filter_severities(findings, severity)
    return {
        "tool": "CyberSentinel LogHunter",
        "version": __version__,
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
) -> None:
    """Analyze logs with optional time, identity, IP, and severity filters."""
    data = _report_data(file, since, until, username, source_ip, severity)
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
    since: str | None = typer.Option(None, "--since", help="Include events at or after this ISO-8601 datetime."),
    until: str | None = typer.Option(None, "--until", help="Include events at or before this ISO-8601 datetime."),
    username: str | None = typer.Option(None, "--username", help="Filter by exact username."),
    source_ip: str | None = typer.Option(None, "--ip", help="Filter by exact source IP address."),
    severity: str | None = typer.Option(None, "--severity", help="Filter findings: low,medium,high,critical."),
) -> None:
    """Generate a filtered JSON, CSV, or plain-text investigation report."""
    selected_format = format.lower()
    if selected_format not in {"json", "csv", "txt"}:
        raise typer.BadParameter("Format must be json, csv, or txt.")
    data = _report_data(file, since, until, username, source_ip, severity)
    destination = output
    if output == Path("reports/loghunter-report.json") and selected_format != "json":
        destination = output.with_suffix(f".{selected_format}")
    write_report(data, destination, selected_format)
    console.print(f"[green]Report written to:[/green] {destination}")


@app.command()
def monitor(
    file: Path = typer.Argument(..., help="Log file to follow."),
) -> None:
    """Monitor a log file for new events (planned feature)."""
    console.print("[yellow]Live monitoring is not implemented yet.[/yellow]")
    console.print(f"Requested file: {file}")


if __name__ == "__main__":
    app()
