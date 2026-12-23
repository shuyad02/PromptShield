"""Control Plane authentication endpoints (Argon2id + JWT + rotating refresh cookie)."""

from __future__ import annotations

import re
from datetime import UTC, timedelta

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.config import get_settings
from app.core.database import get_db
from app.core.security import (
    create_access_token,
    generate_refresh_token,
    hash_password,
    sha256_hex,
    verify_password,
)
from app.models.base import new_uuid, utc_now
from app.models.organization import Organization
from app.models.user import RefreshToken, User, UserRole
from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserResponse
from app.schemas.common import MessageResponse

router = APIRouter(prefix="/auth", tags=["auth"])


def _slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:72] or "default-org"


def _set_refresh_cookie(response: Response, raw_token: str) -> None:
    settings = get_settings()
    response.set_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        value=raw_token,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
        httponly=True,
        secure=settings.REFRESH_COOKIE_SECURE,
        samesite=settings.REFRESH_COOKIE_SAMESITE,
        path=f"{settings.API_V1_PREFIX}/auth",
    )


def _clear_refresh_cookie(response: Response) -> None:
    settings = get_settings()
    response.delete_cookie(
        key=settings.REFRESH_COOKIE_NAME,
        path=f"{settings.API_V1_PREFIX}/auth",
    )


async def _issue_session_tokens(
    db: AsyncSession,
    response: Response,
    user: User,
    family_id: str | None = None,
) -> tuple[TokenResponse, RefreshToken]:
    settings = get_settings()
    access_token, expires_in = create_access_token(
        subject=user.id,
        role=user.role,
        org_id=user.org_id,
        email=user.email,
    )
    raw_refresh, refresh_hash = generate_refresh_token()
    token_record = RefreshToken(
        user_id=user.id,
        token_hash=refresh_hash,
        family_id=family_id or new_uuid(),
        expires_at=utc_now() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    )
    db.add(token_record)
    await db.flush()

    _set_refresh_cookie(response, raw_refresh)
    token_response = TokenResponse(
        access_token=access_token,
        expires_in=expires_in,
        user=UserResponse.model_validate(user),
    )
    return token_response, token_record


@router.post("/register", response_model=TokenResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """Register a user and issue an access token + HttpOnly rotating refresh cookie.

    Prevents privilege escalation: if the target organization already exists,
    self-registered users are assigned the least-privileged `developer` role.
    """
    normalized_email = payload.email.lower()
    existing = await db.execute(select(User).where(User.email == normalized_email))
    if existing.scalar_one_or_none() is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email already exists",
        )

    org_slug = _slugify(payload.organization_name)
    org_result = await db.execute(select(Organization).where(Organization.slug == org_slug))
    org = org_result.scalar_one_or_none()

    if org is None:
        org = Organization(name=payload.organization_name, slug=org_slug)
        db.add(org)
        await db.flush()
        assigned_role = payload.role.value
    else:
        # Prevent self-assigning admin/analyst into an existing organization.
        assigned_role = UserRole.DEVELOPER.value

    user = User(
        org_id=org.id,
        email=normalized_email,
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=assigned_role,
        last_login_at=utc_now(),
    )
    db.add(user)
    await db.flush()

    token_response, _ = await _issue_session_tokens(db, response, user)
    await db.commit()
    return token_response


@router.post("/login", response_model=TokenResponse)
async def login(
    payload: LoginRequest,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """Authenticate with email/password (Argon2id) and issue JWT + refresh cookie."""
    normalized_email = payload.email.lower()
    result = await db.execute(select(User).where(User.email == normalized_email))
    user = result.scalar_one_or_none()

    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is deactivated",
        )

    user.last_login_at = utc_now()
    token_response, _ = await _issue_session_tokens(db, response, user)
    await db.commit()
    return token_response


@router.post("/refresh", response_model=TokenResponse)
async def refresh_session(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """Rotate opaque refresh token stored in HttpOnly cookie.

    Includes reuse detection: presenting an already-rotated/revoked token
    immediately revokes the entire token family.
    """
    settings = get_settings()
    raw_token = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    if not raw_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing refresh token cookie",
        )

    token_hash = sha256_hex(raw_token)
    result = await db.execute(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
    stored_token = result.scalar_one_or_none()

    if stored_token is None:
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )

    now = utc_now()
    if stored_token.revoked_at is not None:
        # Refresh token reuse detected -> revoke the entire token family!
        await db.execute(
            update(RefreshToken)
            .where(
                RefreshToken.family_id == stored_token.family_id,
                RefreshToken.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        await db.commit()
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token reuse detected; session revoked",
        )

    expires_at = (
        stored_token.expires_at.replace(tzinfo=UTC)
        if stored_token.expires_at.tzinfo is None
        else stored_token.expires_at
    )
    if expires_at <= now:
        stored_token.revoked_at = now
        await db.commit()
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token has expired",
        )

    user_result = await db.execute(select(User).where(User.id == stored_token.user_id))
    user = user_result.scalar_one_or_none()
    if user is None or not user.is_active:
        _clear_refresh_cookie(response)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found or inactive",
        )

    token_response, new_record = await _issue_session_tokens(
        db, response, user, family_id=stored_token.family_id
    )
    stored_token.revoked_at = now
    stored_token.replaced_by_id = new_record.id
    await db.commit()
    return token_response


@router.post("/logout", response_model=MessageResponse)
async def logout(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_db),
) -> MessageResponse:
    """Revoke the current refresh token family and clear the HttpOnly cookie."""
    settings = get_settings()
    raw_token = request.cookies.get(settings.REFRESH_COOKIE_NAME)
    if raw_token:
        token_hash = sha256_hex(raw_token)
        result = await db.execute(select(RefreshToken).where(RefreshToken.token_hash == token_hash))
        stored = result.scalar_one_or_none()
        if stored is not None:
            await db.execute(
                update(RefreshToken)
                .where(
                    RefreshToken.family_id == stored.family_id,
                    RefreshToken.revoked_at.is_(None),
                )
                .values(revoked_at=utc_now())
            )
            await db.commit()

    _clear_refresh_cookie(response)
    return MessageResponse(message="Logged out successfully")


@router.get("/me", response_model=UserResponse)
async def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    """Return the authenticated Control Plane user profile."""
    return UserResponse.model_validate(current_user)
