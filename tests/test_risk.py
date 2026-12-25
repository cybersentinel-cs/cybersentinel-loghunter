"""Unit tests for heuristic finding risk scoring."""

from loghunter.models import Finding
from loghunter.risk import risk_level, score_finding


def make_finding(rule_id: str, event_count: int = 5) -> Finding:
    return Finding(
        rule_id=rule_id,
        severity="high",
        title="Synthetic finding",
        description="Synthetic test evidence.",
        event_count=event_count,
    )


def test_risk_score_increases_with_event_volume():
    low_volume = score_finding(make_finding("SSH-BRUTE-FORCE-001", 2))
    high_volume = score_finding(make_finding("SSH-BRUTE-FORCE-001", 8))

    assert high_volume["risk_score"] > low_volume["risk_score"]


def test_success_after_failures_has_high_base_risk():
    result = score_finding(make_finding("SSH-AUTH-SUCCESS-AFTER-FAILURES-001", 5))

    assert result == {"risk_score": 80, "risk_level": "critical"}


def test_windows_and_cross_platform_rules_have_explicit_risk_baselines():
    windows = score_finding(make_finding("WINDOWS-BRUTE-FORCE-001", 5))
    cross_platform = score_finding(make_finding("CROSS-PLATFORM-AUTH-ATTACK-001", 6))

    assert windows == {"risk_score": 45, "risk_level": "medium"}
    assert cross_platform == {"risk_score": 72, "risk_level": "high"}


def test_scores_are_capped_at_one_hundred():
    result = score_finding(make_finding("SSH-DISTRIBUTED-BRUTE-FORCE-001", 100))

    assert result["risk_score"] == 80
    assert result["risk_score"] <= 100


def test_unknown_rule_receives_conservative_default_score():
    result = score_finding(make_finding("THIRD-PARTY-RULE", 0))

    assert result == {"risk_score": 10, "risk_level": "low"}


def test_risk_level_boundaries():
    assert risk_level(24) == "low"
    assert risk_level(25) == "medium"
    assert risk_level(50) == "high"
    assert risk_level(75) == "critical"



def test_new_milestone_six_rules_have_explicit_risk_baselines():
    unusual_hours = score_finding(make_finding("AUTH-UNUSUAL-HOURS-001", 2))
    privileged = score_finding(make_finding("PRIVILEGED-ACCOUNT-USE-001", 3))

    assert unusual_hours == {"risk_score": 34, "risk_level": "medium"}
    assert privileged == {"risk_score": 61, "risk_level": "high"}



def test_custom_and_threat_intelligence_findings_use_severity_aware_scores():
    custom = make_finding("CUSTOM-SSH-001", 1)
    intel = make_finding("THREAT-INTEL-IP-MATCH-001", 1)

    assert score_finding(custom) == {"risk_score": 57, "risk_level": "high"}
    assert score_finding(intel) == {"risk_score": 57, "risk_level": "high"}



def test_low_confidence_intelligence_match_keeps_medium_risk_score():
    finding = make_finding("THREAT-INTEL-IP-MATCH-001", 1)
    finding = Finding(
        rule_id=finding.rule_id,
        severity="medium",
        title=finding.title,
        description=finding.description,
        event_count=finding.event_count,
    )

    assert score_finding(finding) == {"risk_score": 32, "risk_level": "medium"}


def test_behavioral_new_source_ip_has_medium_risk_baseline():
    result = score_finding(make_finding("BEHAVIOR-NEW-SOURCE-IP-001", 2))
    assert result == {"risk_score": 34, "risk_level": "medium"}
