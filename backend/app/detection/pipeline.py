"""Analysis pipeline: events -> features -> rules + ML + integrity -> assessment -> incident."""
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.timeutil import utcnow
from app.detection.assessment import assess
from app.detection.config import SEVERITY_ORDER, load_config
from app.detection.features import extract_features
from app.detection.ml import MLDetector, MLResult, detector
from app.detection.rules import evaluate
from app.integrity.hasher import IntegrityFinding, check_events
from app.models import ActivityLog, DetectionResult, MonitoredFile, SecurityIncident
from app.models.enums import FileStatus

INCIDENT_DEDUPE_SECONDS = 60


def _top_reason(rule_hits, ml: MLResult, integrity_findings) -> str:
    if rule_hits:
        return max(rule_hits, key=lambda h: h.risk_score).name
    if integrity_findings:
        return "File integrity change"
    if ml.is_anomaly:
        return "ML anomaly"
    return "Combined indicators"


def run_analysis(
    db: Session,
    session_id: str,
    start: datetime,
    end: datetime,
    ml: MLDetector | None = None,
    integrity_findings: list[IntegrityFinding] | None = None,
) -> tuple[DetectionResult | None, SecurityIncident | None]:
    """Analyse one time window. Returns (detection, incident) or (None, None) if nothing happened."""
    cfg = load_config(db)
    events = db.scalars(
        select(ActivityLog)
        .where(ActivityLog.session_id == session_id, ActivityLog.timestamp >= start, ActivityLog.timestamp < end)
        .order_by(ActivityLog.timestamp)
    ).all()
    if not events and not integrity_findings:
        return None, None

    monitored = db.scalar(
        select(func.count()).select_from(MonitoredFile).where(MonitoredFile.status != FileStatus.MISSING.value)
    ) or 0
    seconds = max((end - start).total_seconds(), 1.0)
    features = extract_features(events, monitored, seconds)
    findings = integrity_findings if integrity_findings is not None else check_events(db, events)

    rule_res = evaluate(events, features, cfg, integrity_changed=len(findings))
    ml_res = (ml or detector).score(features) if cfg.ml_enabled else MLResult(available=False, note="ML disabled in settings")
    integrity_score = min(100.0, cfg.points_per_change * len(findings))
    result = assess(rule_res.score, ml_res.risk, integrity_score, cfg)

    explanation = [result.explanation, ml_res.text()]
    if findings:
        shown = ", ".join(f.path.rsplit("/", 1)[-1] for f in findings[:5])
        explanation.append(f"Content changed vs SHA-256 baseline in {len(findings)} file(s): {shown}")

    detection = DetectionResult(
        session_id=session_id, window_start=start, window_end=end,
        rule_score=round(rule_res.score, 1), ml_score=ml_res.risk, ml_raw_score=ml_res.raw_score,
        integrity_score=round(integrity_score, 1), final_score=result.final_score, severity=result.severity,
        triggered_rules=[h.to_dict() for h in rule_res.hits], explanation="\n".join(explanation),
    )
    db.add(detection)
    db.flush()

    incident = None
    if SEVERITY_ORDER[result.severity] >= SEVERITY_ORDER["medium"]:
        incident = _create_incident(db, detection, rule_res.hits, ml_res, findings, features)
    db.commit()
    return detection, incident


def _create_incident(db, detection, hits, ml_res, findings, features) -> SecurityIncident | None:
    recent = db.scalars(
        select(SecurityIncident)
        .join(DetectionResult, SecurityIncident.detection_id == DetectionResult.id)
        .where(
            DetectionResult.session_id == detection.session_id,
            SecurityIncident.status == "open",
            SecurityIncident.created_at >= utcnow() - timedelta(seconds=INCIDENT_DEDUPE_SECONDS),
        )
    ).all()
    # Sustained activity should not spam new incidents of the same or lower severity.
    if any(SEVERITY_ORDER[i.severity] >= SEVERITY_ORDER[detection.severity] for i in recent):
        return None

    active = [name for name, score in (("rule", detection.rule_score), ("ml", detection.ml_score),
                                       ("integrity", detection.integrity_score)) if score >= 30]
    method = active[0] if len(active) == 1 else "combined"
    reason = _top_reason(hits, ml_res, findings)
    incident = SecurityIncident(
        detection_id=detection.id,
        title=f"{detection.severity.title()} risk: {reason}",
        description=detection.explanation,
        severity=detection.severity,
        detection_method=method,
    )
    db.add(incident)
    db.flush()
    return incident
