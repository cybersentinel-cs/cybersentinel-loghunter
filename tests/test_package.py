"""Basic package and CLI smoke tests."""

from typer.testing import CliRunner

from loghunter import __version__
from loghunter.cli import app

runner = CliRunner()


def test_version_is_defined() -> None:
    assert __version__ == "0.1.0"


def test_cli_help() -> None:
    result = runner.invoke(app, ["--help"])
    assert result.exit_code == 0
    assert "Analyze security logs locally" in result.stdout


def test_version_option() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert "CyberSentinel LogHunter" in result.stdout
