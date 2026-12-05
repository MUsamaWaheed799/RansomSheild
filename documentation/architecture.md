# System Architecture

```mermaid
flowchart LR
  subgraph Browser
    UI[React + TypeScript dashboard]
  end
  subgraph Backend[FastAPI backend]
    API[REST API + JWT + RBAC]
    WS[WebSocket /ws/alerts]
    MON[Watchdog monitoring service]
    Q[(event queue)]
    RUN[Analysis runner]
    FEAT[Feature extraction]
    RULES[Rule engine]
    ML[Isolation Forest]
    INT[SHA-256 integrity]
    ASSESS[Threat assessment]
  end
  FS[(monitored_test_dir)]
  DB[(SQLite)]
  FS -->|file events| MON --> Q --> DB
  DB --> RUN --> FEAT --> RULES
  FEAT --> ML
  RUN --> INT
  RULES --> ASSESS
  ML --> ASSESS
  INT --> ASSESS
  ASSESS -->|detection + incident| DB
  ASSESS --> WS --> UI
  UI <-->|JSON| API <--> DB
```

## Processing workflow
1. User picks a folder inside the authorized test area. 2. Watchdog starts. 3. Events are queued and stored.
4. Every window (default 10 s) the runner builds numeric features. 5. Rules evaluate thresholds read from `system_settings`.
6. Isolation Forest scores the window. 7. SHA-256 compares touched files with their baselines.
8. Threat assessment combines 40% rule + 35% ML + 25% integrity into 0-100 and a severity.
9. Medium or higher creates an incident. 10. WebSocket pushes alerts. 11. Everything is stored in SQLite.
12. Administrators acknowledge, resolve or suspend monitoring.

## Severity and escalation
0-29 Low, 30-59 Medium, 60-79 High, 80-100 Critical. If one component alone scores 80 or more the severity is
at least High; if two components do, it is Critical. This keeps strong individual findings visible even when the weighted
average is lower (the weights alone cap rule+ML at 75).

## Module map
`app/monitoring` Watchdog + path guard | `app/detection` features, rules, ML, assessment, pipeline, runner |
`app/integrity` SHA-256 | `app/alerts` WebSocket hub | `app/reports` HTML/CSV/JSON | `app/api` REST routes |
`app/models` + `app/database` SQLAlchemy | `frontend/src` React pages and components.

## Security controls
Argon2id passwords, JWT with expiry, role-based access (admin/analyst/viewer), login lockout, generic login errors,
path guard against traversal and symlink escape, input validation (Pydantic), security log, secrets only in `.env`.
