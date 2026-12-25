"""Shared data models used by parsers, detectors, and reporters."""

from dataclasses import dataclass
from datetime import datetime
from typing import Optional


@dataclass(frozen=True)
class LogEvent:
    """Normalized representation of a parsed log record."""

    timestamp: Optional[datetime]
    hostname: Optional[str]
    service: Optional[str]
    message: str
    source_ip: Optional[str] = None
    username: Optional[str] = None
    event_type: str = "unknown"
    source_file: Optional[str] = None
    event_id: Optional[str] = None


@dataclass(frozen=True)
class Finding:
    """A security-relevant observation produced by a detection rule."""

    rule_id: str
    severity: str
    title: str
    description: str
    source_ip: Optional[str] = None
    event_count: int = 0
    mitre_techniques: tuple[str, ...] = ()
