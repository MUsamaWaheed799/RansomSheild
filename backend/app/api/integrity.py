"""SHA-256 integrity endpoints."""
import os

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.logging_config import security_log
from app.core.timeutil import utcnow
from app.database.session import get_db
from app.detection.pipeline import run_analysis
from app.detection.runner import publish_results
from app.integrity.hasher import create_baseline, verify_directory
from app.models import MonitoredFile
from app.models.enums import Role
from app.models.user import User
from app.monitoring.path_guard import PathNotAuthorized
from app.schemas.detection import incident_out

router = APIRouter(prefix="/api/integrity", tags=["integrity"])
staff = require_roles(Role.ADMIN, Role.ANALYST)


class DirectoryRequest(BaseModel):
    directory: str = Field(min_length=1, max_length=500)


@router.post("/baseline")
def baseline(body: DirectoryRequest, db: Session = Depends(get_db), user: User = Depends(staff)):
    try:
        result = create_baseline(db, body.directory)
    except PathNotAuthorized as exc:
        security_log.warning("Baseline REJECTED: user=%s requested=%r", user.username, body.directory)
        raise HTTPException(400, str(exc))
    security_log.info("Integrity baseline created: %s files by %s", result["files_hashed"], user.username)
    return result


@router.post("/verify")
def verify(body: DirectoryRequest, db: Session = Depends(get_db), user: User = Depends(staff)):
    try:
        report = verify_directory(db, body.directory)
    except PathNotAuthorized as exc:
        raise HTTPException(400, str(exc))
    findings = report.pop("findings")
    detection = incident = None
    if findings:  # content changes feed the same threat assessment as live monitoring
        now = utcnow()
        detection, incident = run_analysis(db, "manual-verify", now, now, integrity_findings=findings)
        publish_results(detection, incident)
    report["findings"] = [f.to_dict() for f in findings]
    report["note"] = ("A changed hash means the file CONTENT changed. This alone does not confirm ransomware.")
    report["detection_id"] = detection.id if detection else None
    report["incident"] = incident_out(incident).model_dump(mode="json") if incident else None
    return report


@router.get("/files")
def list_files(
    status: str | None = Query(None, pattern="^(baseline|unchanged|modified|missing)$"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    query = select(MonitoredFile)
    if status:
        query = query.where(MonitoredFile.status == status)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    rows = db.scalars(query.order_by(MonitoredFile.id.desc()).limit(limit).offset(offset)).all()
    return {
        "total": total, "limit": limit, "offset": offset,
        "items": [{
            "id": r.id, "path": r.path, "name": os.path.basename(r.path), "status": r.status,
            "size_bytes": r.size_bytes, "baseline_hash": r.baseline_hash, "current_hash": r.current_hash,
            "last_checked_at": r.last_checked_at,
        } for r in rows],
    }
