"""Default settings and detection thresholds."""

from dataclasses import dataclass


@dataclass(frozen=True)
class DetectionConfig:
    """Configurable thresholds for suspicious authentication activity."""

    failed_login_threshold: int = 5
    time_window_seconds: int = 300
    username_failed_login_threshold: int = 5
    success_after_failures_threshold: int = 3
    distributed_failed_login_threshold: int = 10
    distributed_min_source_ips: int = 3


DEFAULT_CONFIG = DetectionConfig()
