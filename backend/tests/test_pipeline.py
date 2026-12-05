from datetime import timedelta

from sqlalchemy import select

from app.core.timeutil import utcnow
from app.detection.pipeline import run_analysis
from app.integrity.hasher import IntegrityFinding
from app.models import ActivityLog, SecurityIncident


def add_events(db, sid, kind, n, start, dest_ext=None, prefix="f"):
    for i in range(n):
        db.add(ActivityLog(
            session_id=sid, event_type=kind, file_path=f"/r/{prefix}{i}.txt",
            dest_path=f"/r/{prefix}{i}.{dest_ext}" if dest_ext else None,
            timestamp=start + timedelta(milliseconds=i * 5)))
    db.commit()


def test_normal_activity_creates_no_incident(file_env):
    _r, factory, _s = file_env
    start = utcnow()
    with factory() as db:
        add_events(db, "s1", "modified", 3, start)
        detection, incident = run_analysis(db, "s1", start - timedelta(seconds=1), start + timedelta(seconds=10))
        assert detection.severity == "low" and incident is None


def test_empty_window_returns_nothing(file_env):
    _r, factory, _s = file_env
    with factory() as db:
        assert run_analysis(db, "none", utcnow() - timedelta(seconds=5), utcnow()) == (None, None)


def test_burst_creates_critical_incident_with_explanations(file_env):
    _r, factory, _s = file_env
    start = utcnow()
    with factory() as db:
        add_events(db, "s2", "modified", 80, start)
        add_events(db, "s2", "renamed", 20, start, dest_ext="locked", prefix="g")
        add_events(db, "s2", "deleted", 10, start, prefix="h")
        detection, incident = run_analysis(db, "s2", start - timedelta(seconds=1), start + timedelta(seconds=10))
        assert detection.severity == "critical" and detection.rule_score == 100 and detection.ml_score > 50
        assert {h["rule_id"] for h in detection.triggered_rules} >= {"R001", "R002", "R004", "R006"}
        assert "not a ransomware probability" in detection.explanation
        assert incident.status == "open" and incident.severity == "critical"
        assert incident.detection_method == "combined"


def test_sustained_activity_does_not_spam_incidents(file_env):
    _r, factory, _s = file_env
    start = utcnow()
    with factory() as db:
        add_events(db, "s3", "modified", 90, start)
        run_analysis(db, "s3", start - timedelta(seconds=1), start + timedelta(seconds=5))
        add_events(db, "s3", "modified", 90, start + timedelta(seconds=6), prefix="n")
        run_analysis(db, "s3", start + timedelta(seconds=5), start + timedelta(seconds=15))
        assert len(db.scalars(select(SecurityIncident)).all()) == 1


def test_integrity_findings_alone_produce_integrity_incident(file_env):
    _r, factory, _s = file_env
    findings = [IntegrityFinding(f"/r/{i}.txt", "modified", "a" * 64, "b" * 64) for i in range(5)]
    now = utcnow()
    with factory() as db:
        detection, incident = run_analysis(db, "manual-verify", now, now, integrity_findings=findings)
        assert detection.integrity_score == 100 and detection.rule_score >= 50
        assert incident is not None and incident.severity in ("high", "critical")
