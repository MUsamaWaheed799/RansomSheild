from app.detection.assessment import assess
from tests.test_rules_features import cfg


def test_weighted_score_matches_formula():
    r = assess(rule=50, ml=40, integrity=20, cfg=cfg())
    assert r.final_score == round(.4 * 50 + .35 * 40 + .25 * 20, 1)


def test_severity_boundaries():
    c = cfg(component_floor=101)  # disable escalation to test pure boundaries
    assert assess(29, 29, 29, c).severity == "low"
    assert assess(30, 30, 30, c).severity == "medium"
    assert assess(60, 60, 60, c).severity == "high"
    assert assess(80, 80, 80, c).severity == "critical"


def test_single_strong_finding_stays_visible():
    r = assess(rule=90, ml=0, integrity=0, cfg=cfg())
    assert r.final_score == 36 and r.escalated and r.severity == "high"


def test_two_strong_findings_escalate_to_critical():
    r = assess(rule=100, ml=100, integrity=0, cfg=cfg())
    assert r.final_score == 75 and r.severity == "critical" and r.escalated


def test_weights_are_normalised_and_wording_is_cautious():
    r = assess(100, 100, 100, cfg(weight_rule=2, weight_ml=1, weight_integrity=1))
    assert r.final_score == 100
    assert "not confirmation of ransomware" in r.explanation
