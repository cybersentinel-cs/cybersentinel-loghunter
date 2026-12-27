"""Parser for Windows Security Event Log files exported as XML."""

from __future__ import annotations

import ipaddress
import xml.etree.ElementTree as ET
from collections.abc import Iterator
from datetime import datetime, timezone
from pathlib import Path

from loghunter.models import LogEvent

_AUTH_FAILURE_IDS = {"4625", "4771", "4776"}
_AUTH_SUCCESS_IDS = {"4624"}


def _local_name(tag: str) -> str:
    """Return an XML element name without its optional namespace."""
    return tag.rsplit("}", 1)[-1]


def _event_data(element: ET.Element) -> dict[str, str]:
    """Extract named EventData fields from one Windows event."""
    values: dict[str, str] = {}
    for child in element.iter():
        if _local_name(child.tag) == "Data":
            name = child.attrib.get("Name")
            if name and child.text:
                values[name.casefold()] = child.text.strip()
    return values


def _parse_ip(value: str | None) -> str | None:
    if not value or value in {"-", "::1"}:
        return None
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def parse_windows_event(element: ET.Element, source_file: str | None = None) -> LogEvent | None:
    """Normalize one Windows Event XML element into a LogEvent."""
    system = next(
        (child for child in element if _local_name(child.tag) == "System"),
        None,
    )
    if system is None:
        return None

    event_id = None
    provider = None
    computer = None
    timestamp = None
    for child in system:
        name = _local_name(child.tag)
        if name == "EventID" and child.text:
            event_id = child.text.strip()
        elif name == "Provider":
            provider = child.attrib.get("Name")
        elif name == "Computer" and child.text:
            computer = child.text.strip()
        elif name == "TimeCreated":
            raw_timestamp = child.attrib.get("SystemTime")
            if raw_timestamp:
                try:
                    parsed = datetime.fromisoformat(raw_timestamp.replace("Z", "+00:00"))
                    timestamp = (
                        parsed.astimezone(timezone.utc).replace(tzinfo=None)
                        if parsed.tzinfo is not None
                        else parsed
                    )
                except ValueError:
                    timestamp = None

    if event_id is None:
        return None

    data = _event_data(element)
    username = next(
        (
            data[key]
            for key in ("targetusername", "subjectusername", "username", "user")
            if data.get(key) and data[key] not in {"-", "SYSTEM", "ANONYMOUS LOGON"}
        ),
        None,
    )
    source_ip = next(
        (
            _parse_ip(data[key])
            for key in ("ipaddress", "sourceaddress", "clientaddress")
            if _parse_ip(data.get(key)) is not None
        ),
        None,
    )

    if event_id in _AUTH_FAILURE_IDS:
        event_type = "windows_auth_failed"
    elif event_id in _AUTH_SUCCESS_IDS:
        event_type = "windows_auth_success"
    elif event_id == "4672":
        event_type = "windows_privilege_use"
    else:
        event_type = "unknown"

    details = "; ".join(f"{key}={value}" for key, value in sorted(data.items()))
    message = f"Windows Security Event ID {event_id}"
    if details:
        message = f"{message}: {details}"

    return LogEvent(
        timestamp=timestamp,
        hostname=computer,
        service=provider or "Windows-Security",
        message=message,
        source_ip=source_ip,
        username=username,
        event_type=event_type,
        source_file=source_file,
        event_id=event_id,
    )


def parse_windows_xml_file(path: Path) -> Iterator[LogEvent]:
    """Stream normalized events from Windows Event Viewer XML exports."""
    source = Path(path)
    for _, element in ET.iterparse(source, events=("end",)):
        if _local_name(element.tag) == "Event":
            event = parse_windows_event(element, str(source))
            if event is not None:
                yield event
            element.clear()


class WindowsEventLogError(ValueError):
    """Raised when a Windows EVTX file cannot be safely imported."""


MAX_EVTX_RECORDS = 250_000
MAX_EVENT_XML_CHARS = 1_000_000


def parse_windows_evtx_file(path: Path) -> Iterator[LogEvent]:
    """Stream normalized events from a binary EVTX file using the optional parser."""
    source = Path(path)
    try:
        from Evtx.Evtx import Evtx
    except ImportError as exc:
        raise WindowsEventLogError(
            "Raw EVTX import requires the optional dependency. Install with: "
            'python -m pip install "cybersentinel-loghunter[evtx]" '
            "or install python-evtx in the active environment."
        ) from exc

    try:
        with Evtx(str(source)) as event_log:
            for index, record in enumerate(event_log.records(), start=1):
                if index > MAX_EVTX_RECORDS:
                    raise WindowsEventLogError(
                        f"EVTX import exceeds the {MAX_EVTX_RECORDS}-record safety limit."
                    )
                raw_xml = record.xml()
                if not isinstance(raw_xml, str) or len(raw_xml) > MAX_EVENT_XML_CHARS:
                    raise WindowsEventLogError(
                        f"EVTX record {index} exceeds the XML record size limit."
                    )
                try:
                    element = ET.fromstring(raw_xml)
                except ET.ParseError as exc:
                    raise WindowsEventLogError(
                        f"EVTX record {index} contains invalid event XML."
                    ) from exc
                event = parse_windows_event(element, str(source))
                if event is not None:
                    yield event
    except WindowsEventLogError:
        raise
    except Exception as exc:
        raise WindowsEventLogError(f"Unable to read EVTX file {source}: {exc}") from exc
