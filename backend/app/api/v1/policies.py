"""Policy management CRUD and dry-run inspection simulator endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_roles
from app.core.database import get_db
from app.detection import inspect_text
from app.models.policy import Policy
from app.models.user import User, UserRole
from app.policies import DEFAULT_POLICIES, PolicyAction, PolicyRule, evaluate_policies
from app.schemas.policy import (
    PolicyCreate,
    PolicyResponse,
    PolicyUpdate,
    SimulateInspectRequest,
    SimulateInspectResponse,
)

router = APIRouter(prefix="/policies", tags=["policies"])


def db_policy_to_rule(p: Policy) -> PolicyRule:
    return PolicyRule(
        id=p.id,
        name=p.name,
        priority=p.priority,
        action=PolicyAction(p.action),
        conditions=p.conditions or {},
        enabled=p.enabled,
        description=p.description or "",
        team_id=p.team_id,
    )


async def load_org_policy_rules(db: AsyncSession, org_id: str) -> list[PolicyRule]:
    result = await db.execute(
        select(Policy).where(Policy.org_id == org_id).order_by(Policy.priority.asc())
    )
    db_policies = list(result.scalars().all())
    if not db_policies:
        return DEFAULT_POLICIES
    return [db_policy_to_rule(p) for p in db_policies]


@router.get("", response_model=list[PolicyResponse])
async def list_policies(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[PolicyResponse]:
    result = await db.execute(
        select(Policy)
        .where(Policy.org_id == current_user.org_id)
        .order_by(Policy.priority.asc(), Policy.created_at.asc())
    )
    return [PolicyResponse.model_validate(p) for p in result.scalars().all()]


@router.post("", response_model=PolicyResponse, status_code=status.HTTP_201_CREATED)
async def create_policy(
    payload: PolicyCreate,
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)),
    db: AsyncSession = Depends(get_db),
) -> PolicyResponse:
    policy = Policy(
        org_id=current_user.org_id,
        team_id=payload.team_id,
        name=payload.name,
        description=payload.description,
        enabled=payload.enabled,
        priority=payload.priority,
        action=payload.action,
        conditions=payload.conditions,
    )
    db.add(policy)
    await db.commit()
    await db.refresh(policy)
    return PolicyResponse.model_validate(policy)


@router.post("/simulate", response_model=SimulateInspectResponse)
async def simulate_inspection(
    payload: SimulateInspectRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> SimulateInspectResponse:
    """Live dry-run inspection & policy evaluation simulator (never persists raw secrets)."""
    inspection, vault = inspect_text(payload.prompt)
    try:
        rules = await load_org_policy_rules(db, current_user.org_id)
        decision = evaluate_policies(
            inspection,
            rules,
            model=payload.model,
            environment=payload.environment,
            team_id=payload.team_id,
        )
        return SimulateInspectResponse(
            decision=decision.action.value,
            reason=decision.reason,
            risk_score=inspection.risk_score,
            redacted_prompt=inspection.redacted_text,
            findings=[f.to_safe_dict() for f in inspection.findings],
            injection_signals=[s.to_dict() for s in inspection.injection_signals],
            triggered_policies=decision.triggered_policies,
            placeholders=inspection.placeholders,
            latency_ms=inspection.latency_ms,
        )
    finally:
        vault.clear()


@router.get("/{policy_id}", response_model=PolicyResponse)
async def get_policy(
    policy_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> PolicyResponse:
    result = await db.execute(
        select(Policy).where(Policy.id == policy_id, Policy.org_id == current_user.org_id)
    )
    policy = result.scalar_one_or_none()
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")
    return PolicyResponse.model_validate(policy)


@router.patch("/{policy_id}", response_model=PolicyResponse)
async def update_policy(
    policy_id: str,
    payload: PolicyUpdate,
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)),
    db: AsyncSession = Depends(get_db),
) -> PolicyResponse:
    result = await db.execute(
        select(Policy).where(Policy.id == policy_id, Policy.org_id == current_user.org_id)
    )
    policy = result.scalar_one_or_none()
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")

    for field, value in payload.model_dump(exclude_unset=True).items():
        setattr(policy, field, value)

    await db.commit()
    await db.refresh(policy)
    return PolicyResponse.model_validate(policy)


@router.delete("/{policy_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_policy(
    policy_id: str,
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)),
    db: AsyncSession = Depends(get_db),
) -> None:
    result = await db.execute(
        select(Policy).where(Policy.id == policy_id, Policy.org_id == current_user.org_id)
    )
    policy = result.scalar_one_or_none()
    if policy is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Policy not found")

    await db.delete(policy)
    await db.commit()
