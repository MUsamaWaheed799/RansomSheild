"""User management (admin only)."""
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import require_roles
from app.core.logging_config import security_log
from app.database import crud
from app.database.session import get_db
from app.models.enums import Role
from app.models.user import User
from app.schemas.auth import UserCreate, UserOut

router = APIRouter(prefix="/api/users", tags=["users"])


@router.get("", response_model=list[UserOut])
def list_users(
    db: Session = Depends(get_db), _admin: User = Depends(require_roles(Role.ADMIN))
):
    return list(db.scalars(select(User).order_by(User.id)))


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(
    body: UserCreate,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(Role.ADMIN)),
):
    if crud.get_user_by_username(db, body.username) or crud.get_user_by_email(db, body.email):
        raise HTTPException(status.HTTP_409_CONFLICT, "Username or email already exists")
    user = crud.create_user(db, body.username, body.email, body.password, body.role)
    security_log.info("User created: %s (role=%s) by %s", user.username, user.role, admin.username)
    return user
