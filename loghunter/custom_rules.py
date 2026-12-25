"""Validated JSON-driven custom event-count detection rules."""

from collections import defaultdict
from dataclasses import dataclass
import json
from pathlib import Path
import re

from loghunter.models import Finding, LogEvent

_RULE_ID = re.compile(r"^CUSTOM-[A-Z0-9][A-Z0-9-]{2,47}$")
_ALLOWED_GROUPS = {"source_ip", "username", "event_type"}
_ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}


@dataclass(frozen=True)
class CustomRule:
    """A declarative event-count rule; it cannot execute arbitrary code."""

    rule_id: str
    title: str
    event_type: str
    threshold: int
    window_seconds: int
    group_by: str
    severity: str


def load_custom_rules(path: str | Path) -> list[CustomRule]:
    """Load and strictly validate a JSON custom-rules document."""
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not load custom rules: {exc}") from exc

    if (
        not isinstance(document, dict)
        or type(document.get("schema_version")) is not int
        or document.get("schema_version") != 1
    ):
        raise ValueError("Custom rules must use schema_version 1.")
    raw_rules = document.get("rules")
    if not isinstance(raw_rules, list) or len(raw_rules) > 100:
        raise ValueError("Custom rules must contain a list of at most 100 rules.")

    rules = []
    seen_ids = set()
    required = {
        "rule_id", "title", "event_type", "threshold",
        "window_seconds", "group_by", "severity",
    }
    for index, raw in enumerate(raw_rules):
        if not isinstance(raw, dict) or set(raw) != required:
            fields = ", ".join(sorted(required))
            raise ValueError(
                f"Custom rule {index} must contain exactly: {fields}."
            )
        rule_id = raw["rule_id"]
        title = raw["title"]
        event_type = raw["event_type"]
        threshold = raw["threshold"]
        window = raw["window_seconds"]
        group_by = raw["group_by"]
        severity = raw["severity"]
        if not isinstance(rule_id, str) or not _RULE_ID.fullmatch(rule_id):
            raise ValueError(f"Custom rule {index} has an invalid rule_id.")
        if rule_id in seen_ids:
            raise ValueError(f"Duplicate custom rule_id: {rule_id}.")
        if (
            not isinstance(title, str) or not title.strip()
            or len(title) > 120 or not title.isprintable()
        ):
            raise ValueError(f"Custom rule {rule_id} has an invalid title.")
        if (
            not isinstance(event_type, str) or not event_type.strip()
            or len(event_type) > 80 or not event_type.isprintable()
        ):
            raise ValueError(f"Custom rule {rule_id} has an invalid event_type.")
        if (
            not isinstance(threshold, int) or isinstance(threshold, bool)
            or threshold < 1 or threshold > 100000
        ):
            raise ValueError(f"Custom rule {rule_id} threshold must be between 1 and 100000.")
        if (
            not isinstance(window, int) or isinstance(window, bool)
            or window < 1 or window > 86400
        ):
            raise ValueError(f"Custom rule {rule_id} window_seconds must be between 1 and 86400.")
        if not isinstance(group_by, str) or group_by not in _ALLOWED_GROUPS:
            allowed_groups = sorted(_ALLOWED_GROUPS)
            raise ValueError(
                f"Custom rule {rule_id} group_by must be one of {allowed_groups}."
            )
        if not isinstance(severity, str) or severity not in _ALLOWED_SEVERITIES:
            raise ValueError(f"Custom rule {rule_id} has an invalid severity.")
        seen_ids.add(rule_id)
        rules.append(
            CustomRule(
                rule_id=rule_id,
                title=title.strip(),
                event_type=event_type.strip(),
                threshold=threshold,
                window_seconds=window,
                group_by=group_by,
                severity=severity,
            )
        )
    return rules


def evaluate_custom_rules(
    events: list[LogEvent],
    rules: list[CustomRule],
) -> list[Finding]:
    """Evaluate declarative rolling event-count rules against normalized events."""
    findings = []
    for rule in rules:
        grouped: dict[str, list[LogEvent]] = defaultdict(list)
        for event in events:
            if event.event_type != rule.event_type or event.timestamp is None:
                continue
            value = getattr(event, rule.group_by)
            if value:
                grouped[str(value)].append(event)

        for group_value, records in grouped.items():
            ordered = sorted(records, key=lambda item: item.timestamp)
            left = 0
            for right, current in enumerate(ordered):
                while (
                    current.timestamp - ordered[left].timestamp
                ).total_seconds() > rule.window_seconds:
                    left += 1
                count = right - left + 1
                if count >= rule.threshold:
                    findings.append(
                        Finding(
                            rule_id=rule.rule_id,
                            severity=rule.severity,
                            title=rule.title,
                            description=(
                                f"Observed {count} '{rule.event_type}' events grouped by "
                                f"{rule.group_by}='{group_value}' within "
                                f"{rule.window_seconds} seconds."
                            ),
                            source_ip=group_value if rule.group_by == "source_ip" else None,
                            event_count=count,
                        )
                    )
                    break
    return sorted(findings, key=lambda item: item.rule_id)
