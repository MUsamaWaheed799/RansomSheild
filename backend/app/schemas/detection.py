from datetime import datetime

from pydantic import BaseModel, ConfigDict

from app.models.enums import IncidentStatus


class DetectionOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    session_id: str
    window_start: datetime | None
    window_end: datetime | None
    rule_score: float
    ml_score: float
    ml_raw_score: float | None
    integrity_score: float
    final_score: float
    severity: str
    triggered_rules: list
    explanation: str
    created_at: datetime


class DetectionPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[DetectionOut]


class IncidentOut(BaseModel):
    id: int
    detection_id: int | None
    title: str
    description: str
    severity: str
    detection_method: str
    status: str
    acknowledged_by: str | None
    acknowledged_at: datetime | None
    created_at: datetime
    updated_at: datetime


class IncidentPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[IncidentOut]


class IncidentUpdate(BaseModel):
    status: IncidentStatus


class AnalysisOut(BaseModel):
    detection: DetectionOut | None
    incident: IncidentOut | None


def incident_out(inc) -> IncidentOut:
    return IncidentOut(
        id=inc.id, detection_id=inc.detection_id, title=inc.title, description=inc.description,
        severity=inc.severity, detection_method=inc.detection_method, status=inc.status,
        acknowledged_by=inc.acknowledged_by.username if inc.acknowledged_by else None,
        acknowledged_at=inc.acknowledged_at, created_at=inc.created_at, updated_at=inc.updated_at,
    )
