# Phase 2: Database and Authentication

## Tables
| Table | Purpose | Key relations |
|---|---|---|
| users | Accounts, Argon2id hash, role, lockout fields | - |
| monitored_files | Files under watch + SHA-256 baseline/current hash | - |
| activity_logs | One row per file event (created/modified/deleted/renamed) | file_id -> monitored_files (SET NULL) |
| detection_results | Rule, ML, integrity and final score per window | - |
| security_incidents | Incidents with status workflow | detection_id -> detection_results, acknowledged_by_id -> users |
| system_settings | Configurable thresholds and score weights | updated_by_id -> users |

## Constraints
CHECK constraints restrict roles, event types, severities, statuses and keep all scores within 0-100. SQLite foreign keys are enabled with `PRAGMA foreign_keys=ON`.

## Roles
- admin: everything, including user management
- analyst: (Phase 7+) manage incidents
- viewer: (Phase 8+) read-only dashboards

## Auth security
Argon2id hashing; JWT (HS256, expiry from env); generic login errors; account lock after 5 failed attempts for 15 minutes; all security events written to `backend/logs/security.log`.
