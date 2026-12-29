"""Authentication (PBKDF2 + JWT) and strict 5-role RBAC enforcement with audit logging on denial."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from wipe_common.enums import UserRole
from wipe_server.audit import append_audit_log
from wipe_server.models import User

bearer_scheme = HTTPBearer(auto_error=False)


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("ascii"), 200_000)
    return f"pbkdf2_sha256$200000${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        alg, iters_s, salt, hex_dk = stored_hash.split("$", 3)
        if alg != "pbkdf2_sha256":
            return False
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("ascii"), int(iters_s))
        return hmac.compare_digest(dk.hex(), hex_dk)
    except (ValueError, TypeError):
        return False


def create_access_token(*, username: str, role: str, secret_key: str, expire_minutes: int) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=expire_minutes)).timestamp()),
    }
    return jwt.encode(payload, secret_key, algorithm="HS256")


def decode_access_token(token: str, secret_key: str) -> dict:
    try:
        return jwt.decode(token, secret_key, algorithms=["HS256"])
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"无效或过期的访问令牌: {exc}",
        ) from exc


def get_db_from_request(request: Request):
    session_factory = request.app.state.session_factory
    db: Session = session_factory()
    try:
        yield db
    finally:
        db.close()


def get_current_user(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: Session = Depends(get_db_from_request),
) -> User:
    if creds is None or not creds.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="需要身份认证")

    payload = decode_access_token(creds.credentials, request.app.state.settings.jwt_secret_key)
    username = payload.get("sub", "")
    user = db.execute(select(User).where(User.username == username, User.is_active.is_(True))).scalar_one_or_none()
    if user is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="用户不存在或已禁用")
    return user


def require_roles(*allowed_roles: UserRole):
    """FastAPI dependency enforcing PRD §3.1 5-role RBAC and recording every denied attempt."""
    allowed_set = {r.value for r in allowed_roles}

    def _checker(
        request: Request,
        user: User = Depends(get_current_user),
        db: Session = Depends(get_db_from_request),
    ) -> User:
        if user.role not in allowed_set:
            append_audit_log(
                db,
                actor_username=user.username,
                actor_role=user.role,
                action="RBAC_ACCESS_DENIED",
                target_type="ENDPOINT",
                target_id=f"{request.method} {request.url.path}",
                outcome="DENIED",
                details={
                    "required_roles": sorted(allowed_set),
                    "actual_role": user.role,
                },
            )
            db.commit()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"越权操作被拒绝：当前角色 {user.role} 无权访问此功能 (允许: {sorted(allowed_set)})",
            )
        return user

    return _checker
