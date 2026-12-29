"""Bootstrap helper for initializing the 5 separated RBAC roles in PostgreSQL."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session
from wipe_common.enums import UserRole

from wipe_server.models import User
from wipe_server.security import hash_password


def ensure_user(db: Session, *, username: str, password: str, role: UserRole) -> User:
    existing = db.execute(select(User).where(User.username == username)).scalar_one_or_none()
    if existing is not None:
        return existing
    user = User(
        username=username,
        password_hash=hash_password(password),
        role=role.value,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user
