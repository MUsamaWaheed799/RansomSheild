"""Detection configuration read from the system_settings table (no hardcoded thresholds)."""
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.defaults import DEFAULT_SETTINGS
from app.models import SystemSetting

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class DetectionConfig:
    window_seconds: float
    max_modifications: float
    max_renames: float
    max_deletions: float
    max_extension_changes: float
    integrity_changes: float
    combined_min: int
    points_per_change: float
    weight_rule: float
    weight_ml: float
    weight_integrity: float
    sev_medium: float
    sev_high: float
    sev_critical: float
    component_floor: float
    auto_suspend: bool
    ml_enabled: bool


def _as_bool(value: str) -> bool:
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


def load_config(db: Session) -> DetectionConfig:
    values = {k: v[0] for k, v in DEFAULT_SETTINGS.items()}
    values.update(dict(db.execute(select(SystemSetting.key, SystemSetting.value)).all()))

    def num(key: str) -> float:
        try:
            return float(values[key])
        except (TypeError, ValueError):
            return float(DEFAULT_SETTINGS[key][0])

    return DetectionConfig(
        window_seconds=max(1.0, num("rule.window_seconds")),
        max_modifications=max(1.0, num("rule.max_modifications")),
        max_renames=max(1.0, num("rule.max_renames")),
        max_deletions=max(1.0, num("rule.max_deletions")),
        max_extension_changes=max(1.0, num("rule.max_extension_changes")),
        integrity_changes=max(1.0, num("rule.integrity_changes")),
        combined_min=int(num("rule.combined_min_indicators")),
        points_per_change=num("integrity.points_per_change"),
        weight_rule=num("weight.rule"),
        weight_ml=num("weight.ml"),
        weight_integrity=num("weight.integrity"),
        sev_medium=num("severity.medium"),
        sev_high=num("severity.high"),
        sev_critical=num("severity.critical"),
        component_floor=num("escalation.component_floor"),
        auto_suspend=_as_bool(values["response.auto_suspend_critical"]),
        ml_enabled=_as_bool(values["ml.enabled"]),
    )


def severity_for(score: float, cfg: DetectionConfig) -> str:
    if score >= cfg.sev_critical:
        return "critical"
    if score >= cfg.sev_high:
        return "high"
    if score >= cfg.sev_medium:
        return "medium"
    return "low"
