"""Start/stop the file monitor and read its status."""
from fastapi import APIRouter, Depends, HTTPException, status

from app.alerts.manager import manager
from app.api.deps import get_current_user, require_roles
from app.core.logging_config import security_log
from app.models.enums import Role
from app.models.user import User
from app.monitoring.path_guard import PathNotAuthorized
from app.monitoring.service import MonitoringError, MonitoringService, get_monitoring_service
from app.schemas.monitoring import MonitoringStatus, StartMonitoringRequest

router = APIRouter(prefix="/api/monitoring", tags=["monitoring"])


@router.post("/start", response_model=MonitoringStatus)
def start_monitoring(
    body: StartMonitoringRequest,
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST)),
    service: MonitoringService = Depends(get_monitoring_service),
):
    try:
        service.start(body.directory, started_by=user.username)
    except PathNotAuthorized as exc:
        security_log.warning(
            "Monitoring start REJECTED: user=%s requested=%r reason=%s", user.username, body.directory, exc
        )
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc))
    except MonitoringError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc))
    manager.publish({"type": "monitoring", "data": service.status()})
    return service.status()


@router.post("/stop", response_model=MonitoringStatus)
def stop_monitoring(
    user: User = Depends(require_roles(Role.ADMIN, Role.ANALYST)),
    service: MonitoringService = Depends(get_monitoring_service),
):
    service.stop()
    security_log.info("Monitoring stop requested by %s", user.username)
    manager.publish({"type": "monitoring", "data": service.status()})
    return service.status()


@router.get("/status", response_model=MonitoringStatus)
def monitoring_status(
    _user: User = Depends(get_current_user),
    service: MonitoringService = Depends(get_monitoring_service),
):
    return service.status()
