import json

import numpy as np

from app.detection.features import FEATURE_NAMES
from app.detection.ml import MLDetector, make_dataset, train_and_evaluate

NORMAL = dict(modification_count=3, rename_count=0, deletion_count=0, event_frequency=0.5,
              extension_diversity=0.3, file_change_ratio=0.05)
BURST = dict(modification_count=90, rename_count=40, deletion_count=20, event_frequency=15,
             extension_diversity=0.5, file_change_ratio=0.9)


def test_dataset_has_all_features_and_labels():
    df = make_dataset(1, 50, 20)
    assert set(FEATURE_NAMES) <= set(df.columns) and set(df["label"]) == {0, 1}
    assert len(df) == 70


def test_train_save_load_and_score(tmp_path):
    metrics = train_and_evaluate(tmp_path / "m.joblib", tmp_path / "metrics.json", tmp_path, seed=7)
    for key in ("precision", "recall", "f1", "false_positive_rate", "confusion_matrix"):
        assert key in metrics
    cm = metrics["confusion_matrix"]
    assert cm["tn"] + cm["fp"] + cm["fn"] + cm["tp"] == metrics["test_windows"]
    assert json.loads((tmp_path / "metrics.json").read_text())["f1"] == metrics["f1"]
    for name in ("synthetic_train.csv", "synthetic_validation.csv", "synthetic_test.csv"):
        assert (tmp_path / name).exists()

    det = MLDetector(tmp_path / "m.joblib")  # loaded from disk
    normal, burst = det.score(NORMAL), det.score(BURST)
    assert 0 <= normal.risk < 50 and not normal.is_anomaly
    assert 50 < burst.risk <= 100 and burst.is_anomaly
    assert burst.factors and burst.factors[0]["z"] > 1
    assert "not a ransomware probability" in burst.text()


def test_shipped_model_and_metrics_are_present_and_consistent():
    from app.detection.ml import METRICS_PATH, detector
    m = json.loads(METRICS_PATH.read_text())
    assert detector.score(BURST).risk > detector.score(NORMAL).risk
    assert m["confusion_matrix"]["tp"] + m["confusion_matrix"]["fn"] == 500  # test positives
    assert np.isclose(m["false_positive_rate"],
                      m["confusion_matrix"]["fp"] / (m["confusion_matrix"]["fp"] + m["confusion_matrix"]["tn"]), atol=1e-4)
