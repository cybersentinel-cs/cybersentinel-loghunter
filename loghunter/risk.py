"""Heuristic risk scoring for detected security findings."""

from loghunter.models import Finding

_RULE_BASE_SCORES = {
    "SSH-BRUTE-FORCE-001": 35,
    "SSH-BRUTE-FORCE-002": 25,
    "SSH-AUTH-SUCCESS-AFTER-FAILURES-001": 70,
    "SSH-DISTRIBUTED-BRUTE-FORCE-001": 60,
    "WINDOWS-BRUTE-FORCE-001": 35,
    "WINDOWS-BRUTE-FORCE-002": 25,
    "WINDOWS-AUTH-SUCCESS-AFTER-FAILURES-001": 70,
    "CROSS-PLATFORM-AUTH-ATTACK-001": 60,
    "AUTH-UNUSUAL-HOURS-001": 30,
    "PRIVILEGED-ACCOUNT-USE-001": 55,
    "BEHAVIOR-NEW-SOURCE-IP-001": 30,
}


def risk_level(score: int) -> str:
    """Map a numeric score to a human-readable risk band."""
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def score_finding(finding: Finding) -> dict[str, int | str]:
    """Return a bounded heuristic score; this is not a probability of compromise."""
    custom_severity_scores = {"low": 15, "medium": 30, "high": 55, "critical": 75}
    base_score = _RULE_BASE_SCORES.get(
        finding.rule_id,
        custom_severity_scores.get(finding.severity.lower(), 10)
        if finding.rule_id.startswith("CUSTOM-") or finding.rule_id == "THREAT-INTEL-IP-MATCH-001"
        else 10,
    )
    volume_bonus = min(max(finding.event_count, 0), 10) * 2
    score = min(100, base_score + volume_bonus)
    return {"risk_score": score, "risk_level": risk_level(score)}
