"""Login and current-user endpoints."""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import settings
from app.core.logging_config import security_log
from app.core.security import create_access_token, hash_password, verify_password
from app.core.timeutil import utcnow
from app.database import crud
from app.database.session import get_db
from app.models.user import User
from app.schemas.auth import LoginRequest, TokenResponse, UserOut

router = APIRouter(prefix="/api/auth", tags=["auth"])

# Verified against when the username does not exist, so response time doesn't reveal valid names.
_DUMMY_HASH = hash_password("not-a-real-password")
_INVALID = HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username or password")


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, db: Session = Depends(get_db)) -> TokenResponse:
    user = crud.get_user_by_username(db, body.username)

    if user is None:
        verify_password(body.password, _DUMMY_HASH)
        security_log.warning("Login failed: unknown user '%s'", body.username)
        raise _INVALID

    now = utcnow()
    if user.locked_until and user.locked_until > now:
        security_log.warning("Login blocked (locked): user=%s", user.username)
        raise HTTPException(status.HTTP_423_LOCKED, "Account temporarily locked. Try again later.")

    if not verify_password(body.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.max_failed_logins:
            user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
            user.failed_login_attempts = 0
            security_log.warning("Account locked after repeated failures: user=%s", user.username)
        db.commit()
        security_log.warning("Login failed: bad password user=%s", user.username)
        raise _INVALID

    if not user.is_active:
        security_log.warning("Login denied (disabled): user=%s", user.username)
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Account disabled")

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    db.commit()

    token, expires_in = create_access_token(user.id, user.role)
    security_log.info("Login success: user=%s role=%s", user.username, user.role)
    return TokenResponse(access_token=token, expires_in=expires_in, user=UserOut.model_validate(user))


@router.get("/me", response_model=UserOut)
def me(user: User = Depends(get_current_user)) -> User:
    return user
