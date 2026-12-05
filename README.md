# RansomShield
**Intelligent Ransomware Activity Detection, Prevention & Monitoring System** - a defensive Information Security PBL project.

RansomShield watches an *authorized test folder*, detects ransomware-like file behaviour with rules, an Isolation Forest
model and SHA-256 integrity checks, scores the risk (0-100), raises incidents and shows everything on a live dashboard.
It contains no malware: the included simulator only edits files it created itself.

## Features
- Watchdog monitoring (create / modify / delete / rename) restricted to `monitored_test_dir/`
- Configurable rule engine (R001-R006) and Isolation Forest anomaly detection (explainable, not a probability)
- SHA-256 baselines and integrity verification
- Threat assessment 40% rule / 35% ML / 25% integrity with Low / Medium / High / Critical bands
- Incidents (acknowledge, investigate, resolve, false positive, safe monitoring suspension) and real-time WebSocket alerts
- React dashboard with 9 pages, HTML/CSV/JSON reports, role-based access (admin / analyst / viewer)

## Quick start
**Requirements:** Python 3.11+, Node.js 20+.

```bash
# 1) Backend
cd backend
python -m venv venv
venv\Scripts\activate            # Linux/macOS: source venv/bin/activate
pip install -r requirements.txt
pytest -v                        # optional: runs the 66 backend tests
uvicorn app.main:app --reload --port 8000

# 2) Frontend (new terminal)
cd frontend
npm install
npm run dev
```
Open http://localhost:5173 and sign in with the admin from `backend/.env` (default `admin` / `ChangeMe!2026Now`).
API docs: http://localhost:8000/docs.

**Before publishing to GitHub:** change `ADMIN_PASSWORD` and `SECRET_KEY` in `backend/.env` (it is git-ignored; use
`.env.example` as the template). The admin account is only created when the database is first created.

## Demo
```bash
cd backend
python -m scripts.simulate_activity --dir demo --mode normal --files 3   # calm activity
python -m scripts.simulate_activity --dir demo --mode tamper              # after creating a baseline
python -m scripts.simulate_activity --dir demo --mode burst --files 25    # rapid harmless burst
```
Full script: `documentation/demo_workflow.md`.

## Project layout
```
backend/app/{api,core,database,models,schemas,monitoring,detection,integrity,alerts,reports}
backend/{datasets,ml_models,scripts,tests}   frontend/src/{components,pages,services,hooks,types}
documentation/   architecture, testing, ML evaluation, demo workflow, report, presentation outline
```

## ML model
Retrain and re-evaluate: `python -m app.detection.ml` (writes `datasets/*.csv`, `ml_models/isolation_forest.joblib`, `ml_models/metrics.json`).
Metrics come from synthetic data; see `documentation/ml_evaluation.md` for details and limits.

## Safety and limits
Only folders inside `AUTHORIZED_ROOT` can be monitored (path traversal and symlinks are blocked). A hash change or a high score means
*suspicious activity*, never confirmed ransomware. Prototype for lab use; SQLite and one monitoring session at a time.
