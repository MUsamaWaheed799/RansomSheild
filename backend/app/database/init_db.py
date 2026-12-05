"""Create tables and seed the first admin and default settings.

Run manually:  python -m app.database.init_db
"""
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.defaults import DEFAULT_SETTINGS
from app.core.logging_config import security_log
from app.database import crud
from app.database.base import Base
from app.database.session import SessionLocal, engine
from app.models import SystemSetting  # noqa: F401  (also registers all models)
from app.models.enums import Role

def seed_default_settings(db: Session) -> None:
    existing = set(db.scalars(select(SystemSetting.key)))
    for key, (value, description) in DEFAULT_SETTINGS.items():
        if key not in existing:
            db.add(SystemSetting(key=key, value=value, description=description))
    db.commit()


def seed_admin(db: Session) -> None:
    if not settings.admin_password:
        security_log.warning("ADMIN_PASSWORD not set: no admin account was created")
        return
    if crud.get_user_by_username(db, settings.admin_username):
        return
    crud.create_user(
        db, settings.admin_username, settings.admin_email, settings.admin_password, Role.ADMIN
    )
    security_log.info("Initial admin account '%s' created", settings.admin_username)


def init_db() -> None:
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        seed_default_settings(db)
        seed_admin(db)


if __name__ == "__main__":
    init_db()
    print("Database initialised.")
