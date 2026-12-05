"""Aggregated numbers for the overview dashboard."""
from collections import Counter
from datetime import timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.timeutil import utcnow
from app.database.session import get_db
from app.detection.rules import RULE_CATALOG
from app.models import ActivityLog, DetectionResult, MonitoredFile, SecurityIncident
from app.models.user import User
from app.monitoring.service import MonitoringService, get_monitoring_service
from app.schemas.detection import incident_out
from app.schemas.monitoring import EventOut

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])


@router.get("/stats")
def stats(db: Session = Depends(get_db), _user: User = Depends(get_current_user),
          service: MonitoringService = Depends(get_monitoring_service)):
    count = lambda q: db.scalar(q) or 0  # noqa: E731
    detections = db.scalars(select(DetectionResult)).all()

    rule_counter: Counter = Counter()
    for d in detections:
        for hit in d.triggered_rules or []:
            rule_counter[hit.get("rule_id")] += 1

    since = utcnow().replace(second=0, microsecond=0) - timedelta(minutes=29)
    buckets = Counter(
        ts.replace(second=0, microsecond=0)
        for ts in db.scalars(select(ActivityLog.timestamp).where(ActivityLog.timestamp >= since))
    )
    timeline = [{"time": (since + timedelta(minutes=i)).isoformat(),
                 "count": buckets.get(since + timedelta(minutes=i), 0)} for i in range(30)]

    file_status = dict(db.execute(select(MonitoredFile.status, func.count()).group_by(MonitoredFile.status)).all())
    recent_events = db.scalars(select(ActivityLog).order_by(ActivityLog.timestamp.desc(), ActivityLog.id.desc()).limit(10)).all()
    recent_incidents = db.scalars(select(SecurityIncident).order_by(SecurityIncident.created_at.desc()).limit(5)).all()

    return {
        "monitoring": service.status(),
        "totals": {
            "monitored_files": count(select(func.count()).select_from(MonitoredFile).where(MonitoredFile.status != "missing")),
            "security_events": count(select(func.count()).select_from(ActivityLog)),
            "suspicious_activities": sum(1 for d in detections if d.severity != "low"),
            "critical_incidents": count(select(func.count()).select_from(SecurityIncident).where(SecurityIncident.severity == "critical")),
            "open_incidents": count(select(func.count()).select_from(SecurityIncident).where(SecurityIncident.status == "open")),
        },
        "severity_distribution": {s: sum(1 for d in detections if d.severity == s) for s in ("low", "medium", "high", "critical")},
        "rule_stats": [{"rule_id": rid, "name": name, "count": rule_counter.get(rid, 0)} for rid, name in RULE_CATALOG.items()],
        "ml_stats": {
            "windows_scored": len(detections),
            "windows_flagged": sum(1 for d in detections if d.ml_score >= 50),
            "average_risk": round(sum(d.ml_score for d in detections) / len(detections), 1) if detections else 0.0,
        },
        "integrity": {s: file_status.get(s, 0) for s in ("baseline", "unchanged", "modified", "missing")},
        "events_timeline": timeline,
        "recent_events": [EventOut.model_validate(e).model_dump(mode="json") for e in recent_events],
        "recent_incidents": [incident_out(i).model_dump(mode="json") for i in recent_incidents],
    }
