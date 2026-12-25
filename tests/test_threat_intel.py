"""Tests for local IP reputation feed validation and matching."""

import json

import pytest

from loghunter.models import LogEvent
from loghunter.threat_intel import detect_ip_reputation_matches, load_ip_reputation_feed


def make_event(ip):
    from datetime import datetime, timezone

    return LogEvent(
        timestamp=datetime(2026, 12, 25, tzinfo=timezone.utc),
        hostname="host",
        service="sshd",
        message="synthetic event",
        source_ip=ip,
        username="analyst",
        event_type="auth_failed",
    )


def write_feed(path, indicators, source="Unit Test Feed"):
    path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "source": source,
                "indicators": indicators,
            }
        ),
        encoding="utf-8",
    )


def test_load_feed_and_match_public_ip(tmp_path):
    path = tmp_path / "feed.json"
    write_feed(
        path,
        [{"ip": "8.8.8.8", "confidence": 90, "tags": ["scanner"], "last_seen": "2026-12-24"}],
    )
    source, indicators = load_ip_reputation_feed(path)
    findings = detect_ip_reputation_matches(
        [make_event("8.8.8.8"), make_event("8.8.8.8"), make_event("1.1.1.1")],
        source,
        indicators,
    )

    assert len(findings) == 1
    assert findings[0].rule_id == "THREAT-INTEL-IP-MATCH-001"
    assert findings[0].severity == "high"
    assert findings[0].event_count == 2
    assert "Unit Test Feed" in findings[0].description
    assert "scanner" in findings[0].description


def test_low_confidence_match_is_medium_severity(tmp_path):
    path = tmp_path / "feed.json"
    write_feed(path, [{"ip": "1.1.1.1", "confidence": 40}])
    source, indicators = load_ip_reputation_feed(path)

    findings = detect_ip_reputation_matches([make_event("1.1.1.1")], source, indicators)
    assert findings[0].severity == "medium"


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.5", "192.0.2.10", "::1"])
def test_non_global_ip_indicators_are_rejected(tmp_path, ip):
    path = tmp_path / "feed.json"
    write_feed(path, [{"ip": ip}])

    with pytest.raises(ValueError, match="Non-global"):
        load_ip_reputation_feed(path)


def test_invalid_confidence_and_duplicate_indicators_are_rejected(tmp_path):
    path = tmp_path / "feed.json"
    write_feed(path, [{"ip": "8.8.8.8", "confidence": 101}])
    with pytest.raises(ValueError, match="confidence"):
        load_ip_reputation_feed(path)

    write_feed(path, [{"ip": "8.8.8.8"}, {"ip": "8.8.8.8"}])
    with pytest.raises(ValueError, match="Duplicate"):
        load_ip_reputation_feed(path)


def test_feed_requires_source_and_supported_schema(tmp_path):
    path = tmp_path / "feed.json"
    write_feed(path, [], source="")
    with pytest.raises(ValueError, match="source"):
        load_ip_reputation_feed(path)

    path.write_text(json.dumps({"schema_version": 2, "source": "feed", "indicators": []}))
    with pytest.raises(ValueError, match="schema_version"):
        load_ip_reputation_feed(path)


def test_empty_feed_is_valid_and_matches_nothing(tmp_path):
    path = tmp_path / "feed.json"
    write_feed(path, [])
    source, indicators = load_ip_reputation_feed(path)

    assert detect_ip_reputation_matches([make_event("8.8.8.8")], source, indicators) == []



def test_feed_rejects_non_string_and_control_character_metadata(tmp_path):
    path = tmp_path / "feed.json"
    write_feed(path, [{"ip": 134744072}])
    with pytest.raises(ValueError, match="Invalid IP"):
        load_ip_reputation_feed(path)

    write_feed(path, [{"ip": "8.8.8.8", "tags": ["bad\nvalue"]}])
    with pytest.raises(ValueError, match="tags"):
        load_ip_reputation_feed(path)



def test_boolean_feed_schema_version_is_rejected(tmp_path):
    path = tmp_path / "feed.json"
    path.write_text(
        json.dumps({"schema_version": True, "source": "feed", "indicators": []}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="schema_version 1"):
        load_ip_reputation_feed(path)
