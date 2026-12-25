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
    windows_failed_login_threshold: int = 5
    cross_platform_failed_login_threshold: int = 6
    cross_platform_min_events_per_platform: int = 1
    unusual_login_start_hour_utc: int = 6
    unusual_login_end_hour_utc: int = 22
    privileged_use_threshold: int = 3


DEFAULT_CONFIG = DetectionConfig()
