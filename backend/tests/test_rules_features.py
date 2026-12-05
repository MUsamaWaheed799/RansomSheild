from types import SimpleNamespace as Ev

from app.detection.config import DetectionConfig
from app.detection.features import FEATURE_NAMES, extract_features
from app.detection.rules import evaluate


def cfg(**kw) -> DetectionConfig:
    base = dict(window_seconds=10, max_modifications=20, max_renames=10, max_deletions=10,
                max_extension_changes=8, integrity_changes=3, combined_min=2, points_per_change=20,
                weight_rule=.4, weight_ml=.35, weight_integrity=.25, sev_medium=30, sev_high=60,
                sev_critical=80, component_floor=80, auto_suspend=False, ml_enabled=True)
    base.update(kw)
    return DetectionConfig(**base)


def ev(kind, path="/r/a.txt", dest=None):
    return Ev(event_type=kind, file_path=path, dest_path=dest)


def test_feature_extraction_values():
    events = [ev("modified", "/r/a.txt"), ev("modified", "/r/b.doc"),
              ev("renamed", "/r/c.txt", "/r/c.locked"), ev("deleted", "/r/d.txt")]
    f = extract_features(events, monitored_files=10, window_seconds=10)
    assert set(f) == set(FEATURE_NAMES)
    assert (f["modification_count"], f["rename_count"], f["deletion_count"]) == (2, 1, 1)
    assert f["event_frequency"] == 0.4
    assert f["file_change_ratio"] == 0.4  # 4 files touched / 10 monitored
    assert 0 < f["extension_diversity"] <= 1


def test_empty_window_features_are_zero():
    f = extract_features([], 5, 10)
    assert all(v == 0 for v in f.values())


def test_normal_activity_triggers_nothing():
    events = [ev("modified")] * 3 + [ev("renamed", "/r/a.txt", "/r/b.txt")]
    res = evaluate(events, extract_features(events, 20, 10), cfg())
    assert res.hits == [] and res.score == 0


def test_modification_burst_triggers_r001_with_fields():
    events = [ev("modified", f"/r/{i}.txt") for i in range(30)]
    res = evaluate(events, extract_features(events, 50, 10), cfg())
    hit = res.hits[0]
    assert hit.rule_id == "R001" and hit.risk_score == 75 and hit.severity == "high"
    assert hit.description and hit.detected_at


def test_combined_rule_when_several_indicators_together():
    events = ([ev("modified", f"/r/{i}.txt") for i in range(25)]
              + [ev("renamed", f"/r/{i}.txt", f"/r/{i}.enc") for i in range(12)])
    res = evaluate(events, extract_features(events, 50, 10), cfg())
    ids = {h.rule_id for h in res.hits}
    assert {"R001", "R002", "R004", "R006"} <= ids


def test_thresholds_are_configurable_not_hardcoded():
    events = [ev("modified", f"/r/{i}.txt") for i in range(30)]
    feats = extract_features(events, 50, 10)
    assert evaluate(events, feats, cfg(max_modifications=100)).hits == []
    assert evaluate(events, feats, cfg(max_modifications=10)).score == 100


def test_integrity_rule():
    res = evaluate([], extract_features([], 5, 10), cfg(), integrity_changed=3)
    assert [h.rule_id for h in res.hits] == ["R005"]
