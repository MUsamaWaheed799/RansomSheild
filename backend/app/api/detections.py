"""Detection results, ML information, and on-demand analysis."""
import json

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.timeutil import utcnow
from app.database.session import get_db
from app.detection.config import SEVERITY_ORDER
from app.detection.features import FEATURE_NAMES
from app.detection.ml import METRICS_PATH, detector
from app.detection.pipeline import run_analysis
from app.detection.runner import publish_results
from app.models import DetectionResult
from app.models.enums import Role
from app.models.user import User
from app.monitoring.service import MonitoringService, get_monitoring_service
from app.schemas.detection import AnalysisOut, DetectionOut, DetectionPage, incident_out
from datetime import timedelta

router = APIRouter(prefix="/api/detections", tags=["detections"])


@router.get("", response_model=DetectionPage)
def list_detections(
    session_id: str | None = None,
    min_severity: str | None = Query(None, pattern="^(low|medium|high|critical)$"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    query = select(DetectionResult)
    if session_id:
        query = query.where(DetectionResult.session_id == session_id)
    if min_severity:
        allowed = [s for s, rank in SEVERITY_ORDER.items() if rank >= SEVERITY_ORDER[min_severity]]
        query = query.where(DetectionResult.severity.in_(allowed))
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    items = db.scalars(query.order_by(DetectionResult.created_at.desc(), DetectionResult.id.desc())
                       .limit(limit).offset(offset)).all()
    return DetectionPage(total=total, limit=limit, offset=offset, items=items)


@router.get("/ml/info")
def ml_info(_user: User = Depends(get_current_user)):
    """Model description and the REAL evaluation metrics produced by training (never invented)."""
    metrics = json.loads(METRICS_PATH.read_text()) if METRICS_PATH.exists() else None
    return {
        "available": METRICS_PATH.exists(),
        "feature_names": FEATURE_NAMES,
        "metrics": metrics,
        "disclaimer": "ML scores measure how unusual a time window is compared with normal activity. "
                      "They are anomaly scores, not ransomware probabilities.",
    }


@router.post("/analyze-now", response_model=AnalysisOut)
def analyze_now(
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST)),
    service: MonitoringService = Depends(get_monitoring_service),
):
    """Analyse all not-yet-analysed events of the running session immediately."""
    sid = service.current_session_id
    if sid is None:
        raise HTTPException(409, "Monitoring is not running")
    last_end = db.scalar(select(func.max(DetectionResult.window_end)).where(DetectionResult.session_id == sid))
    start = last_end or service.session_started_at
    detection, incident = run_analysis(db, sid, start, utcnow() + timedelta(seconds=1), ml=detector)
    publish_results(detection, incident)
    return AnalysisOut(
        detection=DetectionOut.model_validate(detection) if detection else None,
        incident=incident_out(incident) if incident else None,
    )


@router.get("/{detection_id}", response_model=DetectionOut)
def get_detection(detection_id: int, db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    detection = db.get(DetectionResult, detection_id)
    if detection is None:
        raise HTTPException(404, "Detection not found")
    return detection
