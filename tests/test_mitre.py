from loghunter.mitre import ATTACK_METADATA_SNAPSHOT, TECHNIQUES, enrich_finding
from loghunter.models import Finding


def test_brute_force_finding_maps_to_verified_attack_techniques():
    finding = Finding("SSH-BRUTE-FORCE-001", "high", "title", "description")
    enriched = enrich_finding(finding)
    assert enriched.mitre_techniques == ("T1110",)
    assert TECHNIQUES["T1110"]["name"] == "Brute Force"
    assert "2026-12-25" in ATTACK_METADATA_SNAPSHOT


def test_unmapped_custom_rule_stays_unmapped():
    finding = Finding("CUSTOM-EXAMPLE", "medium", "title", "description")
    assert enrich_finding(finding).mitre_techniques == ()


def test_successful_ssh_logon_after_failures_maps_remote_ssh_use():
    finding = Finding(
        "SSH-AUTH-SUCCESS-AFTER-FAILURES-001", "high", "title", "description"
    )
    enriched = enrich_finding(finding)
    assert enriched.mitre_techniques == ("T1110", "T1078", "T1021.004")
