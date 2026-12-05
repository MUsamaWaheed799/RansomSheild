"""Read stored file-activity events."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.database.session import get_db
from app.models import ActivityLog
from app.models.enums import EventType
from app.models.user import User
from app.schemas.monitoring import EventPage

router = APIRouter(prefix="/api/events", tags=["events"])


@router.get("", response_model=EventPage)
def list_events(
    session_id: str | None = None,
    event_type: EventType | None = None,
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
):
    query = select(ActivityLog)
    if session_id:
        query = query.where(ActivityLog.session_id == session_id)
    if event_type:
        query = query.where(ActivityLog.event_type == event_type.value)

    total = db.scalar(select(func.count()).select_from(query.subquery()))
    items = db.scalars(
        query.order_by(ActivityLog.timestamp.desc(), ActivityLog.id.desc()).limit(limit).offset(offset)
    ).all()
    return EventPage(total=total, limit=limit, offset=offset, items=items)
