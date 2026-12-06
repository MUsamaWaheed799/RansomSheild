# 🛡️ RansomShield

**Intelligent Ransomware Activity Detection, Prevention & Monitoring System**

A defensive Information Security project (PBL). RansomShield watches an *authorized test folder*, spots
ransomware-like file behaviour using rules, machine learning and SHA-256 integrity checks, scores the risk
from 0 to 100, raises incidents and shows everything on a live web dashboard.

![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-backend-009688?logo=fastapi&logoColor=white)
![React](https://img.shields.io/badge/React-frontend-61DAFB?logo=react&logoColor=black)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6?logo=typescript&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-database-003B57?logo=sqlite&logoColor=white)
![Tests](https://img.shields.io/badge/backend%20tests-66%20passing-brightgreen)

> **Safety first.** RansomShield contains **no malware**. The included simulator only edits files that it
> created itself, inside `monitored_test_dir/`. Nothing is encrypted, and nothing outside the authorized
> folder is ever read or watched.

---

## Table of contents

1. [Features](#features)
2. [How it works](#how-it-works)
3. [Tech stack](#tech-stack)
4. [Project structure](#project-structure)
5. [Getting started](#getting-started)
6. [Configuration](#configuration)
7. [Demo](#demo)
8. [Detection engine](#detection-engine)
9. [Machine-learning model](#machine-learning-model)
10. [API overview](#api-overview)
11. [Testing](#testing)
12. [Security design](#security-design)
13. [Limitations](#limitations)
14. [Documentation](#documentation)
15. [Author](#author)

---

## Features

- **Live file monitoring** with Watchdog (create, modify, delete, rename), restricted to the authorized folder.
- **Rule engine** with six configurable rules (R001 to R006).
- **Anomaly detection** with an Isolation Forest model that explains *why* a window looks unusual.
- **File integrity checking**: SHA-256 baselines, then verification that finds modified or missing files.
- **Threat assessment**: one 0 to 100 score (40% rules, 35% ML, 25% integrity) mapped to
  Low, Medium, High or Critical.
- **Incident management**: acknowledge, investigate, resolve, mark as false positive, or safely suspend
  monitoring. Optional automatic suspension on Critical incidents.
- **Real-time alerts** pushed to the browser over WebSocket.
- **React dashboard** with 9 pages and **HTML / CSV / JSON reports**.
- **Role-based access** for `admin`, `analyst` and `viewer`, with Argon2id password hashing, JWT login and
  account lockout.

## How it works

```mermaid
flowchart LR
    A[Authorized folder<br/>monitored_test_dir] -->|Watchdog events| B[Monitoring service]
    B --> C[(SQLite database)]
    C --> D[Analysis runner<br/>time windows]
    D --> E[Rule engine<br/>R001-R006]
    D --> F[Isolation Forest<br/>anomaly score]
    G[SHA-256 integrity<br/>checker] --> H
    E --> H[Threat assessment<br/>score 0-100]
    F --> H
    H --> I[Incidents]
    I -->|WebSocket| J[React dashboard]
    C --> J
```

1. The monitoring service records file events from the authorized folder.
2. The analysis runner groups events into short time windows and extracts features
   (modifications, renames, deletions, event frequency, extension diversity, file-change ratio).
3. Rules, the ML model and the integrity checker each give a risk score.
4. The assessment combines them. Anything at or above the Medium band becomes an incident and is pushed
   to the dashboard live.

## Tech stack

| Layer | Technology |
|---|---|
| Backend | Python, FastAPI, SQLAlchemy, Pydantic, Uvicorn |
| Monitoring | Watchdog |
| Detection | scikit-learn (Isolation Forest), pandas, NumPy, joblib |
| Security | Argon2id (`argon2-cffi`), JWT (`pyjwt`) |
| Database | SQLite |
| Frontend | React 18, TypeScript, Vite, Tailwind CSS, Chart.js, React Router 7 |
| Testing | pytest, httpx |

## Project structure

```
RansomShield/
├── backend/
│   ├── app/
│   │   ├── api/          REST endpoints and WebSocket
│   │   ├── core/         settings, security, default thresholds
│   │   ├── database/     engine, sessions, initial data
│   │   ├── models/       SQLAlchemy tables
│   │   ├── schemas/      Pydantic request/response models
│   │   ├── monitoring/   Watchdog service and path guard
│   │   ├── detection/    features, rules, ML, assessment, runner
│   │   ├── integrity/    SHA-256 hashing and verification
│   │   ├── alerts/       real-time alert manager
│   │   └── reports/      HTML / CSV / JSON report generator
│   ├── datasets/         synthetic training/validation/test data
│   ├── ml_models/        trained model and metrics
│   ├── scripts/          harmless activity simulator
│   └── tests/            66 automated tests
├── frontend/
│   └── src/{components,pages,services,hooks,types}
├── documentation/        architecture, testing, ML evaluation, demo, report
└── monitored_test_dir/   the only folder that may be monitored
```

## Getting started

**Requirements:** Python 3.11 or newer, Node.js 20 or newer, npm 10 or newer, Git.

### 1. Clone the repository

```bash
git clone https://github.com/MUsamaWaheed799/RansomSheild.git
cd RansomSheild
```

### 2. Create your configuration files

```bash
cp backend/.env.example backend/.env
cp frontend/.env.example frontend/.env
```

Open `backend/.env` and **change `SECRET_KEY` and `ADMIN_PASSWORD`** before first run.
Generate a strong key with:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

### 3. Start the backend

```bash
cd backend
python -m venv venv
source venv/bin/activate          # Windows: venv\Scripts\activate
pip install -r requirements.txt
pytest -v                         # optional: runs the 66 backend tests
uvicorn app.main:app --reload --port 8000
```

The API is now at <http://localhost:8000> and the interactive docs at <http://localhost:8000/docs>.

### 4. Start the frontend (new terminal)

```bash
cd frontend
npm install
npm run dev
```

Open <http://localhost:5173> and sign in with the admin username and password from `backend/.env`.

> The admin account is created only when the database is first created. If you change `ADMIN_PASSWORD`
> later, delete `backend/ransomshield.db` and restart the backend (this removes all stored data).

## Configuration

`backend/.env` (copy from `.env.example`):

| Variable | Purpose | Default |
|---|---|---|
| `DATABASE_URL` | Database location | `sqlite:///./ransomshield.db` |
| `SECRET_KEY` | JWT signing key. **Must be changed.** | placeholder |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Login token lifetime | `60` |
| `CORS_ORIGINS` | Allowed frontend origin | `http://localhost:5173` |
| `AUTHORIZED_ROOT` | The only folder tree that may be monitored | `../monitored_test_dir` |
| `MAX_FAILED_LOGINS` | Failed logins before lockout | `5` |
| `LOCKOUT_MINUTES` | Lockout duration | `15` |
| `ADMIN_USERNAME` / `ADMIN_EMAIL` / `ADMIN_PASSWORD` | First admin account | `admin` / placeholder |

`frontend/.env`: `VITE_API_URL` sets the backend address (default `http://localhost:8000`).

Detection thresholds, weights and severity bands are editable from the **Settings** page, so you do not
need to touch the code to tune them.

## Demo

With the backend and frontend running and signed in as admin, use the simulator from `backend/`:

```bash
python -m scripts.simulate_activity --dir demo --mode normal --files 3    # calm, everyday activity
python -m scripts.simulate_activity --dir demo --mode tamper              # after creating a baseline
python -m scripts.simulate_activity --dir demo --mode burst --files 25    # rapid, harmless burst
```

Suggested flow:

1. **File Integrity**: choose folder `demo` and create a baseline.
2. **Live Monitoring**: start monitoring `demo`.
3. Run the `normal` mode. Events stream in and severity stays **Low**.
4. Run `tamper`, then `burst`.
5. Within about one analysis window, **Security Alerts** shows a **Critical** incident in real time.
6. Open **Detection Center** to see the rule hits, the ML explanation and the combined score.
7. In **Incidents**, acknowledge, suspend monitoring (this only stops the watcher), then resolve.
8. **Reports** downloads the HTML report.

The full 6-minute walkthrough is in [`documentation/demo_workflow.md`](documentation/demo_workflow.md).

## Detection engine

### Rules

| ID | Rule | Triggers when (defaults per 10 s window) |
|---|---|---|
| R001 | Frequent file modifications | more than 20 modifications |
| R002 | Rename burst | more than 10 renames |
| R003 | Mass deletion | more than 10 deletions |
| R004 | Extension change pattern | 8 or more renames that change the extension |
| R005 | Integrity changes | 3 or more files with a changed SHA-256 hash |
| R006 | Multiple indicators together | 2 or more of the above at once |

All thresholds are stored in the database and can be changed in **Settings**.

### Scoring

```
final score = 0.40 × rule risk  +  0.35 × ML anomaly risk  +  0.25 × integrity risk
```

| Final score | Severity |
|---|---|
| below 30 | Low |
| 30 to 59 | Medium |
| 60 to 79 | High |
| 80 and above | Critical |

If a single component reaches 80 or more, severity is kept at least High (two components make it Critical),
so one strong signal cannot be averaged away.

## Machine-learning model

- **Model:** Isolation Forest (200 trees), trained on normal activity only.
- **Features:** modification count, rename count, deletion count, event frequency, extension diversity,
  file-change ratio.
- **Retrain and re-evaluate:** `python -m app.detection.ml` (writes `datasets/*.csv`,
  `ml_models/isolation_forest.joblib` and `ml_models/metrics.json`).

Results on the held-out **synthetic** test set (2,000 windows, seed 42):

| Precision | Recall | F1 | False-positive rate | ROC AUC |
|---|---|---|---|---|
| 97.2% | 97.8% | 97.5% | 0.93% | 0.999 |

> ⚠️ **These numbers come from synthetic data generated by this project.** They show how the model behaves
> on those windows and must **not** be read as real-world ransomware detection accuracy. For example, mass
> deletion recall is 86.6%, and a "bulk save" scenario is flagged 18% of the time. See
> [`documentation/ml_evaluation.md`](documentation/ml_evaluation.md) for details and limits.

## API overview

Interactive docs are served at `/docs` while the backend is running. All endpoints except login and health
need a JWT (`Authorization: Bearer <token>`).

| Area | Endpoints |
|---|---|
| Health | `GET /api/health` |
| Auth | `POST /api/auth/login`, `GET /api/auth/me` |
| Users (admin) | `GET /api/users`, `POST /api/users` |
| Monitoring | `POST /api/monitoring/start`, `POST /api/monitoring/stop`, `GET /api/monitoring/status` |
| Events | `GET /api/events` |
| Detections | `GET /api/detections`, `GET /api/detections/{id}`, `POST /api/detections/analyze-now`, `GET /api/detections/ml/info` |
| Incidents | `GET /api/incidents`, `GET /api/incidents/{id}`, `PATCH /api/incidents/{id}`, `POST /api/incidents/{id}/suspend-monitoring` |
| Integrity | `POST /api/integrity/baseline`, `POST /api/integrity/verify`, `GET /api/integrity/files` |
| Dashboard | `GET /api/dashboard/stats` |
| Reports | `GET /api/reports`, `GET /api/reports/security` |
| Settings | `GET /api/settings`, `PUT /api/settings` |
| Real-time | `WS /ws/alerts` |

## Testing

```bash
cd backend
pytest -v          # 66 tests, about 30 seconds, uses temporary folders and databases
```

| Area | What is verified |
|---|---|
| Authentication and roles | Argon2id hashes, JWT, lockout, role restrictions |
| Database | tables, constraints, no plaintext passwords |
| Path safety | traversal, symlink, sibling-prefix and null-byte rejection |
| Monitoring | create / modify / rename / delete capture, sessions, permissions |
| Rules and features | feature values, rule hits, configurable thresholds |
| ML | dataset, train / save / load, scoring, metrics consistency |
| Integrity | known SHA-256 value, baseline, modified and missing files |
| Assessment | weights, severity boundaries, escalation, cautious wording |
| Pipeline and incidents | normal activity gives no incident, a burst gives a Critical one, de-duplication |
| End to end | real file bursts, then Watchdog, then runner, then incident |

Frontend: `cd frontend && npm run build` runs strict TypeScript checks and a production build.

## Security design

- **Authorized root only.** Every requested folder is fully resolved (`..` and symlinks followed) and checked
  against `AUTHORIZED_ROOT` before it is touched. Traversal, symlink escapes, sibling-prefix tricks and null
  bytes are rejected. The filesystem root can never be authorized.
- **Passwords** are hashed with Argon2id. Accounts lock after repeated failed logins.
- **Role-based access** limits who can start monitoring, change settings or manage users.
- **Secrets stay out of Git.** `.env`, `*.db`, `venv/` and `node_modules/` are in `.gitignore`.
  Use `.env.example` as the template.
- **Cautious wording.** A hash change or a high score means *suspicious activity*, never confirmed ransomware.

To report a security problem in this project, please open a GitHub issue without including secrets or
credentials.

## Limitations

- Prototype for lab and educational use, not a replacement for production endpoint protection.
- It **detects and alerts**. It does not block processes or recover files.
- SQLite and **one monitoring session at a time**.
- ML metrics come from synthetic data (see above).
- Monitoring only covers the authorized folder, by design.

## Documentation

| File | Contents |
|---|---|
| [`documentation/architecture.md`](documentation/architecture.md) | System design |
| [`documentation/testing.md`](documentation/testing.md) | Test plan and coverage |
| [`documentation/ml_evaluation.md`](documentation/ml_evaluation.md) | Model evaluation and limits |
| [`documentation/demo_workflow.md`](documentation/demo_workflow.md) | Live demo script |
| [`documentation/pbl_report.md`](documentation/pbl_report.md) | Project report |
| [`documentation/presentation_outline.md`](documentation/presentation_outline.md) | Presentation outline |

## Author

**Muhammad Usama Waheed**: [@MUsamaWaheed799](https://github.com/MUsamaWaheed799)  
**Hassan Mughal**

Built as an Information Security project-based-learning (PBL) assignment.
