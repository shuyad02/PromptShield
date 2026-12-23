"""Virtual PromptShield API key management (`ps_live_...`, shown once, SHA-256 hashed)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_roles
from app.core.database import get_db
from app.core.security import generate_virtual_api_key
from app.models.api_key import VirtualAPIKey
from app.models.base import utc_now
from app.models.organization import Team
from app.models.user import User, UserRole
from app.schemas.api_key import (
    VirtualKeyCreate,
    VirtualKeyCreatedResponse,
    VirtualKeyResponse,
    VirtualKeyUpdate,
)

router = APIRouter(prefix="/keys", tags=["virtual-keys"])


@router.get("", response_model=list[VirtualKeyResponse])
async def list_virtual_keys(
    team_id: str | None = Query(default=None),
    include_revoked: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[VirtualKeyResponse]:
    """List virtual API keys for the caller's organization (never returns raw keys)."""
    query = select(VirtualAPIKey).where(VirtualAPIKey.org_id == current_user.org_id)
    if team_id:
        query = query.where(VirtualAPIKey.team_id == team_id)
    if not include_revoked:
        query = query.where(VirtualAPIKey.revoked_at.is_(None))
    query = query.order_by(VirtualAPIKey.created_at.desc())

    result = await db.execute(query)
    return [VirtualKeyResponse.model_validate(k) for k in result.scalars().all()]


@router.post("", response_model=VirtualKeyCreatedResponse, status_code=status.HTTP_201_CREATED)
async def create_virtual_key(
    payload: VirtualKeyCreate,
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)),
    db: AsyncSession = Depends(get_db),
) -> VirtualKeyCreatedResponse:
    """Issue a new revocable `ps_live_...` virtual API key (plaintext returned once)."""
    team_result = await db.execute(
        select(Team).where(Team.id == payload.team_id, Team.org_id == current_user.org_id)
    )
    team = team_result.scalar_one_or_none()
    if team is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target team not found in organization",
        )

    raw_key, key_prefix, key_hash = generate_virtual_api_key()
    api_key = VirtualAPIKey(
        org_id=current_user.org_id,
        team_id=team.id,
        created_by_id=current_user.id,
        name=payload.name,
        key_prefix=key_prefix,
        key_hash=key_hash,
        environment=payload.environment,
        scopes=payload.scopes,
        allowed_models=payload.allowed_models,
        allow_rehydration=payload.allow_rehydration,
        rpm_limit=payload.rpm_limit,
        monthly_budget_usd=payload.monthly_budget_usd,
        monthly_token_limit=payload.monthly_token_limit,
        expires_at=payload.expires_at,
    )
    db.add(api_key)
    await db.commit()
    await db.refresh(api_key)

    base = VirtualKeyResponse.model_validate(api_key).model_dump()
    return VirtualKeyCreatedResponse(**base, api_key=raw_key)


@router.get("/{key_id}", response_model=VirtualKeyResponse)
async def get_virtual_key(
    key_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> VirtualKeyResponse:
    result = await db.execute(
        select(VirtualAPIKey).where(
            VirtualAPIKey.id == key_id,
            VirtualAPIKey.org_id == current_user.org_id,
        )
    )
    api_key = result.scalar_one_or_none()
    if api_key is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Virtual key not found")
    return VirtualKeyResponse.model_validate(api_key)


@router.patch("/{key_id}", response_model=VirtualKeyResponse)
async def update_virtual_key(
    key_id: str,
    payload: VirtualKeyUpdate,
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)),
    db: AsyncSession = Depends(get_db),
) -> VirtualKeyResponse:
    result = await db.execute(
        select(VirtualAPIKey).where(
            VirtualAPIKey.id == key_id,
            VirtualAPIKey.org_id == current_user.org_id,
        )
    )
    api_key = result.scalar_one_or_none()
    if api_key is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Virtual key not found")
    if api_key.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot update a revoked virtual key",
        )

    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(api_key, field, value)

    await db.commit()
    await db.refresh(api_key)
    return VirtualKeyResponse.model_validate(api_key)


@router.post("/{key_id}/revoke", response_model=VirtualKeyResponse)
async def revoke_virtual_key(
    key_id: str,
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)),
    db: AsyncSession = Depends(get_db),
) -> VirtualKeyResponse:
    result = await db.execute(
        select(VirtualAPIKey).where(
            VirtualAPIKey.id == key_id,
            VirtualAPIKey.org_id == current_user.org_id,
        )
    )
    api_key = result.scalar_one_or_none()
    if api_key is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Virtual key not found")

    if api_key.revoked_at is None:
        api_key.revoked_at = utc_now()
        await db.commit()
        await db.refresh(api_key)

    return VirtualKeyResponse.model_validate(api_key)
