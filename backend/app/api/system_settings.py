"""View and update detection thresholds, weights and response options."""
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_roles
from app.core.defaults import DEFAULT_SETTINGS
from app.core.logging_config import security_log
from app.database.init_db import seed_default_settings
from app.database.session import get_db
from app.models import SystemSetting
from app.models.enums import Role
from app.models.user import User
from app.monitoring.path_guard import authorized_root

router = APIRouter(prefix="/api/settings", tags=["settings"])

BOOL_KEYS = {"response.auto_suspend_critical", "ml.enabled"}
BOUNDS = {
    "rule.window_seconds": (1, 300), "integrity.points_per_change": (1, 100),
    "weight.rule": (0, 1), "weight.ml": (0, 1), "weight.integrity": (0, 1),
    "severity.medium": (1, 100), "severity.high": (1, 100), "severity.critical": (1, 100),
    "escalation.component_floor": (1, 100),
}
DEFAULT_BOUND = (1, 10000)


class SettingsUpdate(BaseModel):
    values: dict[str, str]


def _validate(merged: dict[str, str]) -> None:
    for key, value in merged.items():
        if key in BOOL_KEYS:
            if value.lower() not in ("true", "false"):
                raise HTTPException(422, f"{key} must be true or false")
            continue
        try:
            number = float(value)
        except ValueError:
            raise HTTPException(422, f"{key} must be a number")
        low, high = BOUNDS.get(key, DEFAULT_BOUND)
        if not low <= number <= high:
            raise HTTPException(422, f"{key} must be between {low} and {high}")
    weights = sum(float(merged[k]) for k in ("weight.rule", "weight.ml", "weight.integrity"))
    if abs(weights - 1.0) > 0.01:
        raise HTTPException(422, f"Weights must add up to 1.0 (currently {weights:.2f})")
    if not float(merged["severity.medium"]) < float(merged["severity.high"]) < float(merged["severity.critical"]):
        raise HTTPException(422, "Severity thresholds must increase: medium < high < critical")


def _listing(db: Session) -> dict:
    seed_default_settings(db)
    rows = {r.key: r for r in db.scalars(select(SystemSetting))}
    return {
        "authorized_root": str(authorized_root()),
        "settings": [{"key": k, "value": rows[k].value, "description": rows[k].description} for k in DEFAULT_SETTINGS],
    }


@router.get("")
def get_settings(db: Session = Depends(get_db), _user: User = Depends(get_current_user)):
    return _listing(db)


@router.put("")
def update_settings(body: SettingsUpdate, db: Session = Depends(get_db),
                    admin: User = Depends(require_roles(Role.ADMIN))):
    unknown = [k for k in body.values if k not in DEFAULT_SETTINGS]
    if unknown:
        raise HTTPException(422, f"Unknown setting(s): {', '.join(unknown)}")
    seed_default_settings(db)
    rows = {r.key: r for r in db.scalars(select(SystemSetting))}
    merged = {k: rows[k].value for k in DEFAULT_SETTINGS}
    merged.update({k: v.strip() for k, v in body.values.items()})
    _validate(merged)
    for key, value in body.values.items():
        rows[key].value, rows[key].updated_by_id = value.strip(), admin.id
    db.commit()
    security_log.info("Settings changed by %s: %s", admin.username, ", ".join(body.values))
    return _listing(db)
