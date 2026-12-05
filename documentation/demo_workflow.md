# Live Demonstration Workflow (about 6 minutes)

Prepare: backend (`uvicorn app.main:app --reload`), frontend (`npm run dev`), sign in as `admin`.

1. **Overview** - show the empty dashboard and explain the cards.
2. **Settings** - show thresholds, weights (40/35/25) and the authorized root.
3. **Terminal** (from `backend/`): `python -m scripts.simulate_activity --dir demo --mode normal --files 3`
4. **File Integrity** - folder `demo` -> *Create baseline*. Explain SHA-256 baselines.
5. **Live Monitoring** - folder `demo` -> *Start*. Run `... --mode normal --files 3` again: events stream live, severity stays Low.
6. **Terminal**: `python -m scripts.simulate_activity --dir demo --mode tamper` (appends text to simulator files).
7. **Terminal**: `python -m scripts.simulate_activity --dir demo --mode burst --files 25` (harmless rapid create/modify/rename/delete).
8. Wait one window (about 12 s) or press *Analyze now*. **Security Alerts** shows a Critical incident in real time.
9. **Detection Center** - open the row: rule hits R001-R006, ML explanation, integrity finding, combined score; show ML metrics and disclaimer.
10. **Incidents** - Acknowledge, then *Suspend monitoring* (only stops the watcher), then Resolve.
11. **File Integrity** - *Verify now* shows changed hashes and the "not proof of ransomware" note.
12. **Reports** - download the HTML report.

Safety statement for the audience: the simulator only edits files it created, inside `monitored_test_dir/`; nothing is encrypted.
