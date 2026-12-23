"""FastAPI dependencies for DB sessions, JWT auth, RBAC, and virtual API keys."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.security import VIRTUAL_KEY_PREFIX, decode_access_token, sha256_hex
from app.models.api_key import VirtualAPIKey
from app.models.user import User, UserRole

bearer_scheme = HTTPBearer(auto_error=False)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    """Authenticate a Control Plane user via short-lived Bearer JWT access token."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = decode_access_token(credentials.credentials)
        user_id = payload["sub"]
    except jwt.ExpiredSignatureError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Access token has expired",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid access token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


def require_roles(*allowed_roles: UserRole) -> Callable:
    """RBAC dependency factory enforcing membership in allowed_roles."""
    allowed_values = {r.value for r in allowed_roles}

    async def _role_guard(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_values:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action",
            )
        return current_user

    return _role_guard


async def get_virtual_api_key(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> VirtualAPIKey:
    """Authenticate a proxy caller via virtual PromptShield API key (`ps_live_...`)."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing virtual API key in Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_key = credentials.credentials.strip()
    if not raw_key.startswith(VIRTUAL_KEY_PREFIX):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid PromptShield virtual API key format",
            headers={"WWW-Authenticate": "Bearer"},
        )

    key_hash = sha256_hex(raw_key)
    result = await db.execute(select(VirtualAPIKey).where(VirtualAPIKey.key_hash == key_hash))
    api_key = result.scalar_one_or_none()
    if api_key is None or api_key.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Virtual API key is invalid or revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )

    now = datetime.now(UTC)
    if api_key.expires_at is not None:
        expires_at = (
            api_key.expires_at.replace(tzinfo=UTC)
            if api_key.expires_at.tzinfo is None
            else api_key.expires_at
        )
        if expires_at <= now:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Virtual API key has expired",
                headers={"WWW-Authenticate": "Bearer"},
            )

    api_key.last_used_at = now
    await db.commit()
    await db.refresh(api_key)
    return api_key
