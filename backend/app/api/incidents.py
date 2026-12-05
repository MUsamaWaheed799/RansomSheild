"""Incident management: list, acknowledge, update status, suspend monitoring."""
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.alerts.manager import manager
from app.api.deps import get_current_user, require_roles
from app.core.logging_config import security_log
from app.core.timeutil import utcnow
from app.database.session import get_db
from app.models import SecurityIncident
from app.models.enums import IncidentStatus, Role, Severity
from app.models.user import User
from app.monitoring.service import MonitoringService, get_monitoring_service
from app.schemas.detection import IncidentOut, IncidentPage, IncidentUpdate, incident_out

router = APIRouter(prefix="/api/incidents", tags=["incidents"])
staff = require_roles(Role.ADMIN, Role.ANALYST)


def _get(db: Session, incident_id: int) -> SecurityIncident:
    inc = db.get(SecurityIncident, incident_id)
    if inc is None:
        raise HTTPException(404, "Incident not found")
    return inc


@router.get("", response_model=IncidentPage)
def list_incidents(
    status: IncidentStatus | None = None,
    severity: Severity | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    query = select(SecurityIncident)
    if status:
        query = query.where(SecurityIncident.status == status.value)
    if severity:
        query = query.where(SecurityIncident.severity == severity.value)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.scalars(query.order_by(SecurityIncident.created_at.desc(), SecurityIncident.id.desc())
                      .limit(limit).offset(offset)).all()
    return IncidentPage(total=total, limit=limit, offset=offset, items=[incident_out(r) for r in rows])


@router.get("/{incident_id}", response_model=IncidentOut)
def get_incident(incident_id: int, db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    return incident_out(_get(db, incident_id))


@router.patch("/{incident_id}", response_model=IncidentOut)
def update_incident(incident_id: int, body: IncidentUpdate, db: Session = Depends(get_db),
                    user: User = Depends(staff)):
    inc = _get(db, incident_id)
    inc.status = body.status.value
    if body.status != IncidentStatus.OPEN and inc.acknowledged_by_id is None:
        inc.acknowledged_by_id, inc.acknowledged_at = user.id, utcnow()  # first handler acknowledges
    db.commit()
    db.refresh(inc)
    security_log.info("Incident %s -> %s by %s", inc.id, inc.status, user.username)
    out = incident_out(inc)
    manager.publish({"type": "incident", "data": out.model_dump(mode="json")})
    return out


@router.post("/{incident_id}/suspend-monitoring", response_model=IncidentOut)
def suspend_monitoring(incident_id: int, db: Session = Depends(get_db), user: User = Depends(staff),
                       service: MonitoringService = Depends(get_monitoring_service)):
    """Safe response action: stop the file monitor. Nothing on disk is changed or deleted."""
    inc = _get(db, incident_id)
    service.stop()
    if inc.status == IncidentStatus.OPEN.value:
        inc.status = IncidentStatus.INVESTIGATING.value
        inc.acknowledged_by_id = inc.acknowledged_by_id or user.id
        inc.acknowledged_at = inc.acknowledged_at or utcnow()
    db.commit()
    db.refresh(inc)
    security_log.warning("Monitoring suspended for incident %s by %s", inc.id, user.username)
    manager.publish({"type": "monitoring", "data": service.status()})
    return incident_out(inc)
