"""Small database helpers for users."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import hash_password
from app.models.enums import Role
from app.models.user import User


def get_user_by_username(db: Session, username: str) -> User | None:
    return db.scalar(select(User).where(User.username == username.lower()))


def get_user_by_email(db: Session, email: str) -> User | None:
    return db.scalar(select(User).where(User.email == email.lower()))


def create_user(db: Session, username: str, email: str, password: str, role: Role) -> User:
    user = User(
        username=username.lower(),
        email=email.lower(),
        password_hash=hash_password(password),  # plaintext is never stored
        role=role.value,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user
