"""Offline IP threat-intelligence feed validation and matching."""

from collections import Counter
import ipaddress
import json
from pathlib import Path

from loghunter.models import Finding, LogEvent

_MAX_FEED_BYTES = 5_000_000
_MAX_INDICATORS = 100_000


def load_ip_reputation_feed(path: str | Path) -> tuple[str, dict[str, dict]]:
    """Load a local JSON feed; only globally routable IP indicators are accepted."""
    feed_path = Path(path)
    try:
        if feed_path.stat().st_size > _MAX_FEED_BYTES:
            raise ValueError("IP reputation feed exceeds the 5 MB size limit.")
        document = json.loads(feed_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not load IP reputation feed: {exc}") from exc

    if (
        not isinstance(document, dict)
        or type(document.get("schema_version")) is not int
        or document.get("schema_version") != 1
    ):
        raise ValueError("IP reputation feed must use schema_version 1.")
    source = document.get("source")
    indicators = document.get("indicators")
    if (
        not isinstance(source, str) or not source.strip()
        or len(source) > 120 or not source.isprintable()
    ):
        raise ValueError("IP reputation feed must declare a source name.")
    if not isinstance(indicators, list) or len(indicators) > _MAX_INDICATORS:
        raise ValueError("IP reputation feed must contain at most 100000 indicators.")

    validated = {}
    for index, item in enumerate(indicators):
        if not isinstance(item, dict) or set(item) - {"ip", "confidence", "tags", "last_seen"}:
            raise ValueError(f"Invalid indicator object at index {index}.")
        try:
            if not isinstance(item.get("ip"), str):
                raise ValueError("IP indicators must be strings.")
            address = ipaddress.ip_address(item["ip"])
        except (KeyError, ValueError, TypeError) as exc:
            raise ValueError(f"Invalid IP address at indicator {index}.") from exc
        if not address.is_global:
            raise ValueError(f"Non-global IP indicator rejected: {address}.")
        confidence = item.get("confidence", 50)
        if (
            not isinstance(confidence, int) or isinstance(confidence, bool)
            or not 0 <= confidence <= 100
        ):
            raise ValueError(f"Invalid confidence score at indicator {index}.")
        tags = item.get("tags", [])
        if (
            not isinstance(tags, list) or len(tags) > 20
            or any(
                not isinstance(tag, str) or len(tag) > 40 or not tag.isprintable()
                for tag in tags
            )
        ):
            raise ValueError(f"Invalid tags at indicator {index}.")
        last_seen = item.get("last_seen")
        if last_seen is not None and (
            not isinstance(last_seen, str) or len(last_seen) > 40
            or not last_seen.isprintable()
        ):
            raise ValueError(f"Invalid last_seen value at indicator {index}.")
        normalized = str(address)
        if normalized in validated:
            raise ValueError(f"Duplicate IP indicator: {normalized}.")
        validated[normalized] = {
            "confidence": confidence,
            "tags": tags,
            "last_seen": last_seen,
        }
    return source.strip(), validated


def detect_ip_reputation_matches(
    events: list[LogEvent],
    source: str,
    indicators: dict[str, dict],
) -> list[Finding]:
    """Create findings for log source IPs matching a supplied local intelligence feed."""
    counts = Counter(
        event.source_ip
        for event in events
        if event.source_ip and event.source_ip in indicators
    )
    findings = []
    for source_ip, count in sorted(counts.items()):
        indicator = indicators[source_ip]
        tags = ", ".join(indicator["tags"]) if indicator["tags"] else "unspecified"
        last_seen = indicator["last_seen"] or "not provided"
        findings.append(
            Finding(
                rule_id="THREAT-INTEL-IP-MATCH-001",
                severity="high" if indicator["confidence"] >= 75 else "medium",
                title="Log source IP matches a threat-intelligence indicator",
                description=(
                    f"Source IP {source_ip} matched feed '{source}' with "
                    f"confidence {indicator['confidence']}/100. Tags: {tags}. "
                    f"Indicator last_seen: {last_seen}. Validate feed freshness "
                    "and surrounding activity before escalation."
                ),
                source_ip=source_ip,
                event_count=count,
            )
        )
    return findings
