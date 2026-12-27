"""Tests for Windows Security Event XML imports."""

from datetime import datetime

from loghunter.analyzer import analyze_events
from loghunter.parser import parse_file


WINDOWS_EVENTS = """<?xml version="1.0" encoding="utf-8"?>
<Events xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
  <Event>
    <System>
      <Provider Name="Microsoft-Windows-Security-Auditing" />
      <EventID>4625</EventID>
      <TimeCreated SystemTime="2026-12-25T10:00:00.000Z" />
      <Computer>DC01.example.test</Computer>
    </System>
    <EventData>
      <Data Name="TargetUserName">alice</Data>
      <Data Name="IpAddress">192.0.2.55</Data>
      <Data Name="Status">0xC000006D</Data>
    </EventData>
  </Event>
  <Event>
    <System>
      <Provider Name="Microsoft-Windows-Security-Auditing" />
      <EventID>4624</EventID>
      <TimeCreated SystemTime="2026-12-25T10:02:00+00:00" />
      <Computer>DC01.example.test</Computer>
    </System>
    <EventData>
      <Data Name="TargetUserName">alice</Data>
      <Data Name="IpAddress">198.51.100.8</Data>
    </EventData>
  </Event>
  <Event>
    <System>
      <Provider Name="Microsoft-Windows-Security-Auditing" />
      <EventID>4672</EventID>
      <TimeCreated SystemTime="2026-12-25T10:03:00Z" />
      <Computer>DC01.example.test</Computer>
    </System>
    <EventData>
      <Data Name="SubjectUserName">administrator</Data>
    </EventData>
  </Event>
</Events>
"""


def test_parse_windows_security_xml_events(tmp_path):
    source = tmp_path / "security-events.xml"
    source.write_text(WINDOWS_EVENTS, encoding="utf-8")

    events = list(parse_file(source))

    assert len(events) == 3
    assert events[0].event_id == "4625"
    assert events[0].event_type == "windows_auth_failed"
    assert events[0].username == "alice"
    assert events[0].source_ip == "192.0.2.55"
    assert events[0].timestamp == datetime(2026, 12, 25, 10, 0)
    assert events[0].hostname == "DC01.example.test"
    assert events[0].source_file == str(source)

    assert events[1].event_id == "4624"
    assert events[1].event_type == "windows_auth_success"
    assert events[1].source_ip == "198.51.100.8"

    assert events[2].event_id == "4672"
    assert events[2].event_type == "windows_privilege_use"
    assert events[2].username == "administrator"


def test_windows_xml_unknown_event_is_preserved(tmp_path):
    source = tmp_path / "unknown.xml"
    source.write_text(
        """<Events><Event><System><EventID>9999</EventID>
        <Computer>WORKSTATION01</Computer></System></Event></Events>""",
        encoding="utf-8",
    )

    events = list(parse_file(source))

    assert len(events) == 1
    assert events[0].event_id == "9999"
    assert events[0].event_type == "unknown"



def test_windows_events_do_not_trigger_ssh_detection_rules(tmp_path):
    source = tmp_path / "security-events.xml"
    source.write_text(WINDOWS_EVENTS, encoding="utf-8")

    _, findings = analyze_events(list(parse_file(source)))

    assert findings == []


def test_parse_evtx_file_uses_optional_reader_and_normalizes_events(monkeypatch, tmp_path):
    import sys
    from types import ModuleType

    from loghunter.windows_parser import parse_windows_evtx_file

    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System><Provider Name='Microsoft-Windows-Security-Auditing'/>"
        "<EventID>4625</EventID>"
        "<TimeCreated SystemTime='2026-12-27T10:00:00.000Z'/>"
        "<Computer>dc01.example.test</Computer></System>"
        "<EventData><Data Name='TargetUserName'>alice</Data>"
        "<Data Name='IpAddress'>192.0.2.10</Data></EventData></Event>"
    )

    class FakeRecord:
        def xml(self):
            return xml

    class FakeEvtx:
        def __init__(self, filename):
            self.filename = filename

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def records(self):
            return [FakeRecord()]

    package = ModuleType("Evtx")
    package.__path__ = []
    module = ModuleType("Evtx.Evtx")
    module.Evtx = FakeEvtx
    monkeypatch.setitem(sys.modules, "Evtx", package)
    monkeypatch.setitem(sys.modules, "Evtx.Evtx", module)

    source = tmp_path / "security.evtx"
    source.write_bytes(b"synthetic")
    events = list(parse_windows_evtx_file(source))

    assert len(events) == 1
    assert events[0].event_id == "4625"
    assert events[0].event_type == "windows_auth_failed"
    assert events[0].username == "alice"
    assert events[0].source_ip == "192.0.2.10"
    assert events[0].source_file == str(source)


def test_parse_evtx_file_enforces_record_limit(monkeypatch, tmp_path):
    import sys
    from types import ModuleType

    import pytest

    import loghunter.windows_parser as windows_parser
    from loghunter.windows_parser import WindowsEventLogError, parse_windows_evtx_file

    class FakeRecord:
        def xml(self):
            return "<Event/>"

    class FakeEvtx:
        def __init__(self, _filename):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def records(self):
            return [FakeRecord(), FakeRecord()]

    package = ModuleType("Evtx")
    package.__path__ = []
    module = ModuleType("Evtx.Evtx")
    module.Evtx = FakeEvtx
    monkeypatch.setitem(sys.modules, "Evtx", package)
    monkeypatch.setitem(sys.modules, "Evtx.Evtx", module)
    monkeypatch.setattr(windows_parser, "MAX_EVTX_RECORDS", 1)

    source = tmp_path / "limited.evtx"
    source.write_bytes(b"synthetic")
    with pytest.raises(WindowsEventLogError, match="safety limit"):
        list(parse_windows_evtx_file(source))


def test_parse_file_routes_evtx_extension_to_binary_parser(monkeypatch, tmp_path):
    import loghunter.parser as parser

    sentinel = object()
    monkeypatch.setattr(parser, "parse_windows_evtx_file", lambda _path: iter([sentinel]))
    source = tmp_path / "security.EVTX"
    source.write_bytes(b"synthetic")
    assert list(parser.parse_file(source)) == [sentinel]
