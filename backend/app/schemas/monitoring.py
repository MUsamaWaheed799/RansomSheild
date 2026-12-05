from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class StartMonitoringRequest(BaseModel):
    directory: str = Field(min_length=1, max_length=500, description="Folder inside the authorized test area")


class MonitoringStatus(BaseModel):
    running: bool
    session_id: str | None
    directory: str | None
    started_at: datetime | None
    started_by: str | None
    events_captured: int
    monitored_files: int


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    event_id: str
    session_id: str
    file_id: int | None
    file_path: str
    dest_path: str | None
    event_type: str
    timestamp: datetime


class EventPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[EventOut]
