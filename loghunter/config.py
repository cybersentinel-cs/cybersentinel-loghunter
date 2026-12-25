"""Default settings and detection thresholds."""

from dataclasses import dataclass


@dataclass(frozen=True)
class DetectionConfig:
    """Configurable thresholds for suspicious authentication activity."""

    failed_login_threshold: int = 5
    time_window_seconds: int = 300


DEFAULT_CONFIG = DetectionConfig()
