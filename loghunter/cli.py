"""Command-line interface for CyberSentinel LogHunter."""

from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from loghunter import __version__
from loghunter.analyzer import analyze_events
from loghunter.models import Finding
from loghunter.parser import parse_file
from loghunter.reporter import write_report

app = typer.Typer(
    name="cs-loghunter",
    help="Analyze security logs locally and identify suspicious activity.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


def _version_callback(value: bool) -> bool:
    """Print the package version and exit when --version is supplied."""
    if value:
        console.print(f"CyberSentinel LogHunter {__version__}")
        raise typer.Exit()
    return value


def _load_events(file: Path):
    if not file.is_file():
        raise typer.BadParameter(f"Log file does not exist: {file}")
    try:
        return list(parse_file(file))
    except OSError as exc:
        raise typer.BadParameter(f"Could not read log file: {exc}") from exc


def _finding_dict(finding: Finding) -> dict[str, object]:
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "title": finding.title,
        "description": finding.description,
        "source_ip": finding.source_ip,
        "event_count": finding.event_count,
    }


def _report_data(file: Path) -> dict[str, object]:
    events = _load_events(file)
    summary, findings = analyze_events(events)
    return {
        "tool": "CyberSentinel LogHunter",
        "version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "source_file": str(file),
        "total_events": len(events),
        "summary": summary,
        "findings": [_finding_dict(item) for item in findings],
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
) -> None:
    """Analyze a supported log file and display detected findings."""
    data = _report_data(file)
    console.print(f"[bold]Analyzed:[/bold] {file}")
    console.print(f"Total parsed events: {data['total_events']}")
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
                f"[red][{finding['severity'].upper()}][/red] {finding['title']} — {source}"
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
            f"[red][{finding['severity'].upper()}][/red] {finding['title']}: "
            f"{finding['description']}"
        )


@app.command()
def report(
    file: Path = typer.Argument(..., exists=True, readable=True, help="Log file to analyze."),
    format: str = typer.Option("json", "--format", help="Report format: json, csv, or txt."),
    output: Path = typer.Option(Path("reports/loghunter-report.json"), "--output", "-o"),
) -> None:
    """Generate a JSON, CSV, or plain-text analysis report."""
    selected_format = format.lower()
    if selected_format not in {"json", "csv", "txt"}:
        raise typer.BadParameter("Format must be json, csv, or txt.")
    destination = output
    if output == Path("reports/loghunter-report.json") and selected_format != "json":
        destination = output.with_suffix(f".{selected_format}")
    write_report(_report_data(file), destination, selected_format)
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
