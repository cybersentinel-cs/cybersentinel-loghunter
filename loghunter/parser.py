"""Parsers for common Linux syslog and SSH authentication records."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from pathlib import Path
from collections.abc import Iterator

from loghunter.models import LogEvent
from loghunter.windows_parser import parse_windows_evtx_file, parse_windows_xml_file

_SYSLOG_RE = re.compile(
    r"^(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+"
    r"(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<service>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
_ISO_RE = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?)\s+(?P<host>\S+)\s+"
    r"(?P<service>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
_IP_RE = re.compile(
    r"\b(?:(?:from|for)\s+|rhost(?:=|\s+))(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{3,})\b"
)
_USER_RE = re.compile(
    r"(?:for\s+(?:invalid user\s+)?|user\s+|(?:r?user)=)(?P<user>[\w.@$-]+)"
)
_FAILED_RE = re.compile(
    r"Failed password|authentication failure|FAILED LOGIN|PAM.*authentication error",
    re.IGNORECASE,
)
_SUCCESS_RE = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive)|session opened for user",
    re.I,
)


def _parse_timestamp(match: re.Match[str]) -> datetime | None:
    if "timestamp" in match.groupdict() and match.group("timestamp"):
        value = match.group("timestamp").replace("Z", "+00:00")
        try:
            parsed = datetime.fromisoformat(value)
            if parsed.tzinfo is not None:
                return parsed.astimezone(timezone.utc).replace(tzinfo=None)
            return parsed
        except ValueError:
            return None
    try:
        value = (
            f"{datetime.now().year} {match.group('month')} "
            f"{match.group('day')} {match.group('time')}"
        )
        return datetime.strptime(value, "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def _extract_ip(message: str) -> str | None:
    match = _IP_RE.search(message)
    if not match:
        return None
    candidate = match.group("ip")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def _classify(service: str, message: str) -> str:
    if _FAILED_RE.search(message):
        return "auth_failed"
    if _SUCCESS_RE.search(message):
        return "auth_success"
    if service.startswith("sudo"):
        return "sudo"
    return "unknown"


def parse_line(raw: str, source_file: str | None = None) -> LogEvent | None:
    """Parse one supported log record without executing or interpreting its content."""
    match = _SYSLOG_RE.match(raw) or _ISO_RE.match(raw)
    if not match:
        return None
    message = match.group("message")
    service = match.group("service")
    user_match = _USER_RE.search(message)
    if service.startswith("sudo"):
        sudo_match = re.match(r"^([\w.@$-]+)\s+:", message)
        username = (
            sudo_match.group(1)
            if sudo_match
            else (user_match.group("user") if user_match else None)
        )
    else:
        username = user_match.group("user") if user_match else None
    return LogEvent(
        timestamp=_parse_timestamp(match),
        hostname=match.group("host"),
        service=service,
        message=message,
        source_ip=_extract_ip(message),
        username=username,
        event_type=_classify(service, message),
        source_file=source_file,
    )


def parse_file(path: Path) -> Iterator[LogEvent]:
    """Yield normalized events from Linux syslog-style log files.

    Unrecognized lines are skipped. The parser never executes content from logs.
    """
    source = Path(path)
    if source.suffix.lower() == ".xml":
        yield from parse_windows_xml_file(source)
        return
    if source.suffix.lower() == ".evtx":
        yield from parse_windows_evtx_file(source)
        return
    with source.open("r", encoding="utf-8", errors="replace") as handle:
        for line in handle:
            event = parse_line(line.rstrip("\r\n"), str(source))
            if event is not None:
                yield event
