"""Log parsing interfaces and format-specific parsers."""

from pathlib import Path
from typing import Iterator

from loghunter.models import LogEvent


def parse_file(path: Path) -> Iterator[LogEvent]:
    """Parse a supported log file into normalized events.

    The first parser implementation will support common Linux syslog-style records.
    """
    raise NotImplementedError("Linux authentication log parsing is planned for the next milestone.")
