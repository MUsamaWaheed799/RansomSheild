# Phase 3: File Activity Monitoring

## Data flow
Watchdog thread -> FileEventHandler (normalizes) -> in-memory queue -> writer thread -> SQLite
(`activity_logs` + `monitored_files`) -> subscribers (used by detection in Phase 4).

The Watchdog thread does no database work, so a burst of events cannot block file-system watching.

## Captured per event
Event ID (UUID), monitoring session ID, file reference (`file_id`), event type
(created / modified / deleted / renamed), source path, destination path (renames), capture timestamp.

## Safety: authorized test area
`app/monitoring/path_guard.py` resolves every requested path (following `..` and symlinks) and
accepts it only if it is inside `AUTHORIZED_ROOT` (default `monitored_test_dir/`). Rejected requests
are written to the security log. The simulator script obeys the same guard and only touches files
it created itself; it never encrypts or overwrites anything.

## Endpoints
| Method | Path | Roles |
|---|---|---|
| POST | /api/monitoring/start `{ "directory": "demo" }` | admin, analyst |
| POST | /api/monitoring/stop | admin, analyst |
| GET | /api/monitoring/status | any logged-in user |
| GET | /api/events?session_id=&event_type=&limit=&offset= | any logged-in user |

## Known limitations (by design for now)
- One monitoring session at a time.
- Editors may emit several `modified` events (or temp files) for one save; Phase 4 groups events into time windows.
- Existing files are registered without hashes; SHA-256 baselines arrive in Phase 6.
