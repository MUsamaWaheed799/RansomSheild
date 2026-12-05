# ML Evaluation (generated from backend/ml_models/metrics.json)

**Important:** all numbers below come from *synthetic* data created by `app/detection/ml.py`.
They show how the model behaves on simulated windows, not real-world ransomware detection accuracy.
Re-create them any time with `python -m app.detection.ml`.

| Item | Value |
|---|---|
| Model | IsolationForest(n_estimators=200, max_samples=256) |
| Training windows (normal only) | 3000 |
| Validation windows (threshold chosen here) | 1100 |
| Separate labelled test windows | 2000 |
| Precision | 0.9722 |
| Recall | 0.978 |
| F1-score | 0.9751 |
| False-positive rate | 0.0093 |
| ROC AUC | 0.999 |

## Confusion matrix (test set)
| | Predicted normal | Predicted suspicious |
|---|---|---|
| Actual normal | 1486 | 14 |
| Actual suspicious | 11 | 489 |

## Recall by simulated scenario
- modification_burst: 1.0
- rename_burst: 0.9902
- mass_deletion: 0.8657
- combined: 1.0
- mild_suspicious: 0.9873

## Flag rate on normal scenarios (false alarms)
- idle: 0.0
- editing: 0.0
- organizing: 0.0
- bulk_save: 0.1818

## Reading the results honestly
- The synthetic classes are well separated, so scores are high. Real activity is messier.
- Benign bulk saves (many files at once) are the main source of false positives.
- Mass deletion has the lowest recall because mild deletion bursts overlap with normal tidying.
- The ML output is an *anomaly risk*, never a ransomware probability.
