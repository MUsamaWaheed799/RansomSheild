# RansomShield - PBL Report (Information Security)
**Team / Student names:** ______  **Course:** ______  **Date:** ______

## 1. Introduction
Ransomware encrypts, renames and deletes files at high speed. RansomShield is a defensive prototype that
monitors an authorized test folder, detects ransomware-like *behaviour*, and helps administrators respond.
It contains no malware and never encrypts anything.

## 2. Objectives
Monitor files; detect suspicious patterns by rules and machine learning; verify integrity with SHA-256;
combine results into a risk score; raise alerts and incidents; provide a dashboard and reports.

## 3. Design
See `architecture.md` (diagram, workflow, module map). Stack: React/TypeScript/Tailwind/Chart.js frontend;
FastAPI/SQLAlchemy/SQLite backend; Watchdog; scikit-learn.

## 4. Implementation
- **Monitoring:** Watchdog observer -> queue -> SQLite (`activity_logs`, `monitored_files`).
- **Rules:** R001 modification frequency, R002 rename burst, R003 mass deletion, R004 extension changes,
  R005 integrity changes, R006 several indicators together. Thresholds live in `system_settings`.
- **ML:** Isolation Forest trained on normal windows only; six features; threshold chosen on validation data.
- **Integrity:** SHA-256 baselines and comparison; a content change is reported as a change, not as ransomware.
- **Assessment:** 40% rule + 35% ML + 25% integrity, severity bands, escalation for strong single findings.
- **Security:** Argon2id, JWT, RBAC, login lockout, path guard, security log.

## 5. Testing and evaluation
See `testing.md` and `ml_evaluation.md`. Add your own dashboard screenshots here.

## 6. Limitations
Synthetic training data; detection is behaviour-based on file events only (no process or network visibility);
legitimate bulk operations can raise false alarms; SQLite and a single monitoring session suit a lab, not production.

## 7. Future work
Real-world benign datasets, per-process attribution, email/Slack notifications, sandboxed quarantine,
PostgreSQL, multi-session monitoring.

## 8. Conclusion
RansomShield demonstrates a complete, safe pipeline from file events to explainable alerts and incident handling.
