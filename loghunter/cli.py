"""Command-line interface for CyberSentinel LogHunter."""

from typing import Optional

import typer
from rich.console import Console

from loghunter import __version__

app = typer.Typer(
    name="cs-loghunter",
    help="Analyze security logs locally and identify suspicious activity.",
    no_args_is_help=True,
    add_completion=False,
)
console = Console()


@app.callback()
def main(
    version: Optional[bool] = typer.Option(
        None, "--version", help="Show the installed version and exit."
    ),
) -> None:
    """CyberSentinel LogHunter command-line entry point."""
    if version:
        console.print(f"CyberSentinel LogHunter {__version__}")
        raise typer.Exit()


@app.command()
def analyze(
    file: str = typer.Argument(..., help="Path to the log file to analyze."),
    show_ips: bool = typer.Option(False, "--show-ips", help="Group events by source IP."),
) -> None:
    """Analyze a supported log file."""
    console.print(f"[yellow]Analysis engine is under development.[/yellow] Input: {file}")
    if show_ips:
        console.print("IP grouping will be available in a later development milestone.")


@app.command()
def detect(
    rule: str = typer.Argument(..., help="Detection rule (currently planned: brute-force)."),
    file: str = typer.Argument(..., help="Path to the log file to inspect."),
) -> None:
    """Run a detection rule against a log file."""
    console.print(f"[yellow]Detection engine is under development.[/yellow] Rule: {rule} | File: {file}")


@app.command()
def report(
    file: str = typer.Argument(..., help="Path to the log file to analyze."),
    format: str = typer.Option("json", "--format", help="Report format: json, csv, or txt."),
) -> None:
    """Generate a structured analysis report."""
    console.print(f"[yellow]Report generation is under development.[/yellow] {file} ({format})")


@app.command()
def monitor(
    file: str = typer.Argument(..., help="Path to a log file to follow."),
) -> None:
    """Monitor a log file for new events."""
    console.print(f"[yellow]Real-time monitoring is planned.[/yellow] File: {file}")


if __name__ == "__main__":
    app()
