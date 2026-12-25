"""Export findings and analysis summaries."""

from pathlib import Path
from typing import Any


def write_json_report(data: dict[str, Any], destination: Path) -> None:
    """Write a JSON report to the destination path."""
    raise NotImplementedError("Report serialization is planned for the next milestone.")
