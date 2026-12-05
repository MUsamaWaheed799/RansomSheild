# Testing Documentation

Run: `cd backend && pytest -v` (about 35 s; uses temporary folders and databases, never your real data).

| Area | Test file | What is verified |
|---|---|---|
| Authentication, RBAC | test_auth.py, test_security.py | Argon2id hashes, JWT, lockout, role restrictions |
| Database | test_database.py | six tables, CHECK constraints, no plaintext passwords |
| Path safety | test_path_guard.py | traversal, symlink, sibling-prefix and null-byte rejection |
| File monitoring | test_monitoring_service.py, test_monitoring_api.py | create/modify/rename/delete capture, sessions, permissions |
| Features and rules | test_rules_features.py | feature values, rule hits, configurable thresholds |
| ML | test_ml.py | dataset, train/save/load, scoring, metrics consistency |
| Integrity | test_integrity.py | known SHA-256 value, baseline, modified/missing detection |
| Risk assessment | test_assessment.py | weights, severity boundaries, escalation, cautious wording |
| Pipeline and incidents | test_pipeline.py | normal = no incident, burst = critical incident, de-duplication |
| API and integration | test_detection_api.py | detections, incidents, dashboard, reports, settings, WebSocket |
| End to end | test_end_to_end.py | real file bursts -> Watchdog -> runner -> incident; normal editing stays low |

## Test scenarios from the brief
Normal creation / modification / deletion (test_monitoring_service), harmless simulated suspicious activity
(test_end_to_end, simulator), rule detection, ML detection, SHA-256 verification, risk classification,
incident generation, authentication, role-based authorization, database operations, frontend/backend integration.

## Frontend
`cd frontend && npm run build` runs strict TypeScript checks and a production build. The UI has no automated browser
tests; use the manual walkthrough in `documentation/demo_workflow.md`.

## Rule: no invented results
ML metrics are produced by `python -m app.detection.ml` and stored in `backend/ml_models/metrics.json`.
