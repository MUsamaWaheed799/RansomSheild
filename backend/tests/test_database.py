import pytest
from sqlalchemy import inspect, select
from sqlalchemy.exc import IntegrityError

from app.models import ActivityLog, DetectionResult, SecurityIncident, User

EXPECTED_TABLES = {
    "users",
    "monitored_files",
    "activity_logs",
    "detection_results",
    "security_incidents",
    "system_settings",
}


def test_all_six_tables_exist(db_engine):
    assert EXPECTED_TABLES <= set(inspect(db_engine).get_table_names())


def test_no_plaintext_passwords_stored(client, session_factory):
    with session_factory() as db:
        for user in db.scalars(select(User)):
            assert user.password_hash.startswith("$argon2id$")


def test_invalid_event_type_rejected(session_factory):
    with session_factory() as db:
        db.add(ActivityLog(session_id="s1", file_path="a.txt", event_type="exploded"))
        with pytest.raises(IntegrityError):
            db.commit()


def test_score_out_of_range_rejected(session_factory):
    with session_factory() as db:
        db.add(DetectionResult(session_id="s1", final_score=150, severity="low"))
        with pytest.raises(IntegrityError):
            db.commit()


def test_incident_defaults_and_relationship(session_factory):
    with session_factory() as db:
        det = DetectionResult(session_id="s1", final_score=85, severity="critical")
        db.add(det)
        db.flush()
        inc = SecurityIncident(
            detection_id=det.id, title="Burst of renames", severity="critical",
            detection_method="combined",
        )
        db.add(inc)
        db.commit()
        assert inc.status == "open"
        assert det.incidents[0].title == "Burst of renames"
