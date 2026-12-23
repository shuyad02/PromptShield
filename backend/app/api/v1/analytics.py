"""Security & cost analytics aggregation endpoints for the Control Plane UI."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.audit import AuditLog
from app.models.organization import Team
from app.models.usage import UsageRecord
from app.models.user import User
from app.services.audit_ledger import verify_audit_chain

router = APIRouter(prefix="/analytics", tags=["analytics"])


@router.get("/overview")
async def get_overview(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """High-level KPI summary for the Security Command Center."""
    logs = (
        await db.execute(select(AuditLog).where(AuditLog.org_id == current_user.org_id))
    ).scalars().all()
    usage = (
        await db.execute(select(UsageRecord).where(UsageRecord.org_id == current_user.org_id))
    ).scalars().all()
    chain = await verify_audit_chain(db)

    total_requests = len(logs)
    threats_blocked = sum(1 for row in logs if row.action_taken == "BLOCK")
    secrets_redacted = 0
    pii_redacted = 0
    for row in logs:
        for finding in row.findings_summary or []:
            cat = finding.get("category")
            if cat == "secret":
                secrets_redacted += 1
            elif cat == "pii":
                pii_redacted += 1

    total_tokens = sum(u.total_tokens for u in usage)
    total_cost_usd = round(sum(u.cost_usd for u in usage), 4)
    # Estimate avoided cost from blocked prompts/abuse & efficient routing
    estimated_cost_saved_usd = round(threats_blocked * 0.042 + total_cost_usd * 0.18, 2)
    avg_latency_ms = round(
        sum(row.latency_ms for row in logs) / max(1, total_requests), 2
    )

    return {
        "total_requests": total_requests,
        "threats_blocked": threats_blocked,
        "secrets_redacted": secrets_redacted,
        "pii_redacted": pii_redacted,
        "total_tokens": total_tokens,
        "total_cost_usd": total_cost_usd,
        "estimated_cost_saved_usd": estimated_cost_saved_usd,
        "avg_latency_ms": avg_latency_ms,
        "chain_valid": chain.valid,
        "chain_length": chain.checked_entries,
    }


@router.get("/timeseries")
async def get_timeseries(
    days: int = Query(default=7, ge=1, le=90),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    """Daily traffic vs blocked vs redacted counts for Recharts."""
    now = datetime.now(UTC).date()
    start_date = now - timedelta(days=days - 1)
    buckets: dict[str, dict] = {
        (start_date + timedelta(days=i)).isoformat(): {
            "date": (start_date + timedelta(days=i)).strftime("%b %d"),
            "iso_date": (start_date + timedelta(days=i)).isoformat(),
            "allowed": 0,
            "redacted": 0,
            "blocked": 0,
            "warned": 0,
            "total": 0,
        }
        for i in range(days)
    }

    logs = (
        await db.execute(select(AuditLog).where(AuditLog.org_id == current_user.org_id))
    ).scalars().all()
    for row in logs:
        if not row.created_at:
            continue
        day_key = row.created_at.date().isoformat()
        if day_key not in buckets:
            continue
        b = buckets[day_key]
        b["total"] += 1
        if row.action_taken == "BLOCK":
            b["blocked"] += 1
        elif row.action_taken == "REDACT":
            b["redacted"] += 1
        elif row.action_taken == "WARN_AND_LOG":
            b["warned"] += 1
        else:
            b["allowed"] += 1

    return list(buckets.values())


@router.get("/top-policies")
async def get_top_policies(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    logs = (
        await db.execute(select(AuditLog).where(AuditLog.org_id == current_user.org_id))
    ).scalars().all()
    counts: Counter[str] = Counter()
    for row in logs:
        for name in row.triggered_policies or []:
            counts[name] += 1
    return [{"policy": name, "count": count} for name, count in counts.most_common(6)]


@router.get("/recent-threats")
async def get_recent_threats(
    limit: int = Query(default=10, ge=1, le=50),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    rows = (
        await db.execute(
            select(AuditLog)
            .where(
                AuditLog.org_id == current_user.org_id,
                AuditLog.action_taken.in_(["BLOCK", "REDACT", "WARN_AND_LOG"]),
            )
            .order_by(AuditLog.sequence_number.desc())
            .limit(limit)
        )
    ).scalars().all()
    return [
        {
            "id": r.id,
            "sequence_number": r.sequence_number,
            "action_taken": r.action_taken,
            "risk_score": r.risk_score,
            "model": r.model,
            "provider": r.provider,
            "triggered_policies": r.triggered_policies or [],
            "redacted_prompt": r.redacted_prompt,
            "created_at": r.created_at.isoformat() if r.created_at else None,
        }
        for r in rows
    ]


@router.get("/usage-by-team")
async def get_usage_by_team(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[dict]:
    teams = (
        await db.execute(select(Team).where(Team.org_id == current_user.org_id))
    ).scalars().all()
    usage = (
        await db.execute(select(UsageRecord).where(UsageRecord.org_id == current_user.org_id))
    ).scalars().all()

    tokens_map: dict[str, int] = defaultdict(int)
    cost_map: dict[str, float] = defaultdict(float)
    for u in usage:
        if u.team_id:
            tokens_map[u.team_id] += u.total_tokens
            cost_map[u.team_id] += u.cost_usd

    return [
        {
            "team_id": t.id,
            "team_name": t.name,
            "used_tokens": tokens_map[t.id],
            "monthly_token_limit": t.monthly_token_limit,
            "used_usd": round(cost_map[t.id], 4),
            "monthly_budget_usd": t.monthly_budget_usd,
        }
        for t in teams
    ]
