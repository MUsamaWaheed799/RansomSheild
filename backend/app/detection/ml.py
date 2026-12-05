"""Isolation Forest anomaly detection (scikit-learn).

IMPORTANT: the output is an *anomaly risk* (how unusual a window looks compared with
normal activity). It is NOT the probability that ransomware is present.

Train / evaluate:   python -m app.detection.ml
"""
import json
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score, roc_auc_score

from app.detection.features import FEATURE_NAMES

BACKEND_DIR = Path(__file__).resolve().parents[2]
DATASET_DIR = BACKEND_DIR / "datasets"
MODEL_DIR = BACKEND_DIR / "ml_models"
MODEL_PATH = MODEL_DIR / "isolation_forest.joblib"
METRICS_PATH = MODEL_DIR / "metrics.json"
WINDOW_SECONDS = 10.0

NORMAL_SCENARIOS = ["idle", "editing", "organizing", "bulk_save"]
SUSPICIOUS_SCENARIOS = ["modification_burst", "rename_burst", "mass_deletion", "combined", "mild_suspicious"]


# ----------------------------------------------------------------- synthetic data
def _row(rng, mod, ren, dele, cre, ext, ratio, scenario, label):
    return {
        "modification_count": mod,
        "rename_count": ren,
        "deletion_count": dele,
        "event_frequency": (mod + ren + dele + cre) / WINDOW_SECONDS,
        "extension_diversity": float(rng.uniform(*ext)),
        "file_change_ratio": float(rng.uniform(*ratio)),
        "scenario": scenario,
        "label": label,
    }


def _normal_row(rng):
    kind = rng.choice(NORMAL_SCENARIOS, p=[0.35, 0.40, 0.20, 0.05])
    i = lambda lo, hi: int(rng.integers(lo, hi))  # noqa: E731
    if kind == "idle":
        return _row(rng, i(0, 3), 0, 0, i(0, 3), (0.05, 0.5), (0.0, 0.05), kind, 0)
    if kind == "editing":
        return _row(rng, min(12, int(rng.poisson(4)) + 1), i(0, 2), i(0, 2), i(0, 4), (0.05, 0.5), (0.01, 0.2), kind, 0)
    if kind == "organizing":
        return _row(rng, i(0, 4), i(2, 9), i(0, 4), i(0, 4), (0.05, 0.6), (0.03, 0.3), kind, 0)
    return _row(rng, i(10, 23), i(0, 4), i(0, 4), i(5, 21), (0.05, 0.4), (0.1, 0.4), kind, 0)  # bulk_save


def _suspicious_row(rng):
    kind = rng.choice(SUSPICIOUS_SCENARIOS, p=[0.25, 0.20, 0.15, 0.25, 0.15])
    i = lambda lo, hi: int(rng.integers(lo, hi))  # noqa: E731
    if kind == "modification_burst":
        return _row(rng, i(25, 121), i(0, 6), i(0, 6), i(0, 6), (0.05, 0.6), (0.3, 1.0), kind, 1)
    if kind == "rename_burst":
        return _row(rng, i(5, 61), i(12, 71), i(0, 8), i(0, 5), (0.1, 0.9), (0.3, 1.0), kind, 1)
    if kind == "mass_deletion":
        return _row(rng, i(0, 31), i(0, 11), i(12, 61), i(0, 3), (0.05, 0.6), (0.3, 1.0), kind, 1)
    if kind == "combined":
        return _row(rng, i(15, 81), i(10, 51), i(5, 41), i(0, 6), (0.1, 0.9), (0.4, 1.0), kind, 1)
    return _row(rng, i(14, 27), i(6, 15), i(4, 11), i(0, 6), (0.1, 0.7), (0.2, 0.6), kind, 1)  # mild


def make_dataset(seed: int, n_normal: int, n_suspicious: int) -> pd.DataFrame:
    rng = np.random.default_rng(seed)
    rows = [_normal_row(rng) for _ in range(n_normal)] + [_suspicious_row(rng) for _ in range(n_suspicious)]
    return pd.DataFrame(rows).sample(frac=1.0, random_state=seed).reset_index(drop=True)


# ----------------------------------------------------------------- training
def train_and_evaluate(model_path=MODEL_PATH, metrics_path=METRICS_PATH, dataset_dir=DATASET_DIR, seed=42) -> dict:
    """Train on NORMAL data only, tune the threshold on validation data, report on a separate test set."""
    train = make_dataset(seed, 3000, 0)
    val = make_dataset(seed + 1, 800, 300)
    test = make_dataset(seed + 2, 1500, 500)
    dataset_dir = Path(dataset_dir)
    dataset_dir.mkdir(parents=True, exist_ok=True)
    train.to_csv(dataset_dir / "synthetic_train.csv", index=False)
    val.to_csv(dataset_dir / "synthetic_validation.csv", index=False)
    test.to_csv(dataset_dir / "synthetic_test.csv", index=False)

    model = IsolationForest(n_estimators=200, max_samples=256, random_state=seed)
    model.fit(train[FEATURE_NAMES].to_numpy())

    def raw(df):  # higher = more anomalous
        return -model.score_samples(df[FEATURE_NAMES].to_numpy())

    raw_train, raw_val, raw_test = raw(train), raw(val), raw(test)

    # threshold chosen on VALIDATION data only (best F1)
    candidates = np.unique(np.percentile(raw_val, np.linspace(50, 99.5, 250)))
    best_t, best_f1 = candidates[0], -1.0
    for t in candidates:
        f1 = f1_score(val["label"], (raw_val >= t).astype(int), zero_division=0)
        if f1 >= best_f1:
            best_t, best_f1 = float(t), f1
    lo = float(np.median(raw_train))
    hi = float(np.percentile(raw_val[val["label"] == 1], 95))
    if hi <= best_t:
        hi = best_t + (best_t - lo)

    mean = train[FEATURE_NAMES].mean().to_dict()
    std = train[FEATURE_NAMES].std().to_dict()

    # evaluation on the held-out labelled TEST set
    pred = (raw_test >= best_t).astype(int)
    y = test["label"].to_numpy()
    tn, fp, fn, tp = confusion_matrix(y, pred, labels=[0, 1]).ravel()
    per_scenario = {
        s: round(float(pred[(test["scenario"] == s).to_numpy()].mean()), 4)
        for s in SUSPICIOUS_SCENARIOS
    }
    false_alarm = {
        s: round(float(pred[(test["scenario"] == s).to_numpy()].mean()), 4) for s in NORMAL_SCENARIOS
    }
    metrics = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "data_note": "Synthetic data generated by app/detection/ml.py. Results show behaviour on synthetic "
                     "windows only and must not be read as real-world ransomware detection accuracy.",
        "model": "IsolationForest(n_estimators=200, max_samples=256)",
        "features": FEATURE_NAMES,
        "seed": seed,
        "train_windows": int(len(train)),
        "validation_windows": int(len(val)),
        "test_windows": int(len(test)),
        "threshold": round(best_t, 6),
        "precision": round(float(precision_score(y, pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y, pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y, pred, zero_division=0)), 4),
        "false_positive_rate": round(float(fp / (fp + tn)), 4),
        "roc_auc": round(float(roc_auc_score(y, raw_test)), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "recall_by_suspicious_scenario": per_scenario,
        "flag_rate_by_normal_scenario": false_alarm,
    }
    bundle = {"model": model, "threshold": best_t, "lo": lo, "hi": hi, "mean": mean, "std": std,
              "feature_names": FEATURE_NAMES}
    Path(model_path).parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(bundle, model_path)
    Path(metrics_path).write_text(json.dumps(metrics, indent=2))
    return metrics


# ----------------------------------------------------------------- inference
@dataclass
class MLResult:
    risk: float = 0.0            # 0-100 anomaly risk (NOT a probability)
    raw_score: float | None = None
    is_anomaly: bool = False
    factors: list[dict] = field(default_factory=list)
    available: bool = True
    note: str = ""

    def text(self) -> str:
        if not self.available:
            return self.note
        if not self.factors:
            return f"ML anomaly risk {self.risk:.0f}/100 - activity looks typical."
        parts = [f"{f['feature']}={f['value']:.2f} (normal avg {f['normal_mean']:.2f}, {f['z']:+.1f} std devs)"
                 for f in self.factors]
        return f"ML anomaly risk {self.risk:.0f}/100 (an unusualness score, not a ransomware probability). " \
               f"Main factors: " + "; ".join(parts)


class MLDetector:
    def __init__(self, model_path=MODEL_PATH):
        self._path = Path(model_path)
        self._bundle = None
        self._lock = threading.Lock()

    def ensure_model(self) -> None:
        with self._lock:
            if self._bundle is None:
                if not self._path.exists():
                    train_and_evaluate(model_path=self._path)
                self._bundle = joblib.load(self._path)

    def score(self, features: dict) -> MLResult:
        try:
            self.ensure_model()
        except Exception as exc:  # model problems must never stop detection
            return MLResult(available=False, note=f"ML model unavailable: {exc}")
        b = self._bundle
        x = np.array([[features[n] for n in b["feature_names"]]], dtype=float)
        raw = float(-b["model"].score_samples(x)[0])
        t, lo, hi = b["threshold"], b["lo"], b["hi"]
        if raw <= t:
            risk = 50.0 * max(0.0, raw - lo) / max(t - lo, 1e-9)
        else:
            risk = 50.0 + 50.0 * min(1.0, (raw - t) / max(hi - t, 1e-9))
        factors = []
        for name in b["feature_names"]:
            mean, std = b["mean"][name], b["std"][name]
            scale = max(std, 0.05 * abs(mean), 1e-3)
            z = (features[name] - mean) / scale
            if z > 1.0:
                factors.append({"feature": name, "value": float(features[name]),
                                "normal_mean": float(mean), "z": float(z)})
        factors.sort(key=lambda f: f["z"], reverse=True)
        return MLResult(risk=round(float(min(100.0, risk)), 1), raw_score=raw, is_anomaly=raw >= t,
                        factors=factors[:3])


detector = MLDetector()

if __name__ == "__main__":
    print(json.dumps(train_and_evaluate(), indent=2))
