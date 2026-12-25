"""Versioned, evidence-conscious MITRE ATT&CK technique metadata."""

from loghunter.models import Finding

ATTACK_VERSION = "Enterprise ATT&CK live reference checked 2026-12-25"

# Mappings are intentionally limited to behaviors directly represented by a rule.
# A technique association is investigative context, not proof of adversary activity.
TECHNIQUES = {
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Initial Access; Persistence; Privilege Escalation; Defense Evasion",
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    "T1021.004": {
        "name": "Remote Services: SSH",
        "tactic": "Lateral Movement",
        "url": "https://attack.mitre.org/techniques/T1021/004/",
    },
    "T1548.003": {
        "name": "Abuse Elevation Control Mechanism: Sudo and Sudo Caching",
        "tactic": "Privilege Escalation",
        "url": "https://attack.mitre.org/techniques/T1548/003/",
    },
}

RULE_TECHNIQUES = {
    "SSH-BRUTE-FORCE-001": ("T1110", "T1021.004"),
    "SSH-BRUTE-FORCE-002": ("T1110",),
    "SSH-AUTH-SUCCESS-AFTER-FAILURES-001": ("T1110", "T1078", "T1021.004"),
    "SSH-DISTRIBUTED-BRUTE-FORCE-001": ("T1110",),
    "WINDOWS-BRUTE-FORCE-001": ("T1110",),
    "WINDOWS-BRUTE-FORCE-002": ("T1110",),
    "WINDOWS-AUTH-SUCCESS-AFTER-FAILURES-001": ("T1110", "T1078"),
    "CROSS-PLATFORM-AUTH-ATTACK-001": ("T1110",),
    "AUTH-UNUSUAL-HOURS-001": ("T1078",),
    "PRIVILEGED-ACCOUNT-USE-001": ("T1548.003",),
    "BEHAVIOR-NEW-SOURCE-IP-001": ("T1078",),
}


def enrich_finding(finding: Finding) -> Finding:
    """Return a finding enriched with known ATT&CK metadata."""
    from dataclasses import replace

    return replace(finding, mitre_techniques=RULE_TECHNIQUES.get(finding.rule_id, ()))
