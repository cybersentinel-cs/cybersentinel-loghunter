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
