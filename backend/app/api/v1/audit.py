"""Tamper-evident Audit Explorer, Hash Chain Verifier, and CSV/JSON Export endpoints."""

from __future__ import annotations

import csv
import io
import json
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import StreamingResponse
from sqlalchemy import and_, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user, require_roles
from app.core.config import get_settings
from app.core.database import get_db
from app.models.audit import AuditLog
from app.models.user import User, UserRole
from app.services.audit_ledger import verify_audit_chain

router = APIRouter(prefix="/audit", tags=["audit"])

# Tracks original risk_score for non-production interactive tamper demos.
_DEMO_TAMPER_BACKUP: dict[str, int] = {}


def _serialize_log(log: AuditLog) -> dict:
    return {
        "id": log.id,
        "sequence_number": log.sequence_number,
        "org_id": log.org_id,
        "team_id": log.team_id,
        "api_key_id": log.api_key_id,
        "request_id": log.request_id,
        "event_type": log.event_type,
        "action_taken": log.action_taken,
        "model": log.model,
        "provider": log.provider,
        "risk_score": log.risk_score,
        "findings_summary": log.findings_summary or [],
        "triggered_policies": log.triggered_policies or [],
        "redacted_prompt": log.redacted_prompt,
        "latency_ms": log.latency_ms,
        "estimated_cost_usd": log.estimated_cost_usd,
        "prev_hash": log.prev_hash,
        "entry_hash": log.entry_hash,
        "created_at": log.created_at.isoformat() if log.created_at else None,
    }


def _build_filters(
    *,
    org_id: str,
    action: str | None,
    min_risk_score: int | None,
    team_id: str | None,
    q: str | None,
):
    filters = [AuditLog.org_id == org_id]
    if action:
        filters.append(AuditLog.action_taken == action.upper())
    if min_risk_score is not None:
        filters.append(AuditLog.risk_score >= min_risk_score)
    if team_id:
        filters.append(AuditLog.team_id == team_id)
    if q:
        like_term = f"%{q}%"
        filters.append(
            or_(
                AuditLog.redacted_prompt.ilike(like_term),
                AuditLog.request_id.ilike(like_term),
                AuditLog.model.ilike(like_term),
            )
        )
    return and_(*filters)


@router.get("/logs")
async def list_audit_logs(
    action: str | None = Query(default=None),
    min_risk_score: int | None = Query(default=None, ge=0, le=100),
    team_id: str | None = Query(default=None),
    q: str | None = Query(default=None),
    limit: int = Query(default=50, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """List searchable, filterable tamper-evident audit logs."""
    clause = _build_filters(
        org_id=current_user.org_id,
        action=action,
        min_risk_score=min_risk_score,
        team_id=team_id,
        q=q,
    )
    all_rows = (
        await db.execute(
            select(AuditLog).where(clause).order_by(AuditLog.sequence_number.desc())
        )
    ).scalars().all()
    total = len(all_rows)
    page = all_rows[offset : offset + limit]
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "items": [_serialize_log(row) for row in page],
    }


@router.get("/verify")
async def verify_chain(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Replay the SHA-256 hash chain and detect any tampered or deleted records."""
    verification = await verify_audit_chain(db)
    return verification.to_dict()


@router.get("/export")
async def export_audit_logs(
    export_format: Literal["json", "csv"] = Query(default="csv", alias="format"),
    action: str | None = Query(default=None),
    min_risk_score: int | None = Query(default=None, ge=0, le=100),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> StreamingResponse:
    """Export filtered audit logs as JSON or CSV download."""
    clause = _build_filters(
        org_id=current_user.org_id,
        action=action,
        min_risk_score=min_risk_score,
        team_id=None,
        q=None,
    )
    rows = (
        await db.execute(
            select(AuditLog).where(clause).order_by(AuditLog.sequence_number.desc()).limit(2000)
        )
    ).scalars().all()
    serialized = [_serialize_log(r) for r in rows]

    if export_format == "json":
        content = json.dumps(serialized, indent=2)
        return StreamingResponse(
            iter([content]),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="promptshield-audit.json"'},
        )

    buf = io.StringIO()
    fieldnames = [
        "sequence_number",
        "created_at",
        "request_id",
        "action_taken",
        "risk_score",
        "model",
        "provider",
        "latency_ms",
        "estimated_cost_usd",
        "triggered_policies",
        "redacted_prompt",
        "prev_hash",
        "entry_hash",
    ]
    writer = csv.DictWriter(buf, fieldnames=fieldnames)
    writer.writeheader()
    for item in serialized:
        writer.writerow(
            {
                **{k: item.get(k) for k in fieldnames},
                "triggered_policies": "; ".join(item.get("triggered_policies") or []),
            }
        )
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="promptshield-audit.csv"'},
    )


@router.post("/demo/tamper")
async def demo_simulate_tamper(
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Non-production demo endpoint that alters a log row in SQL to showcase verification."""
    settings = get_settings()
    if settings.APP_ENV == "production":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tamper simulation is disabled in production",
        )

    rows = (
        await db.execute(
            select(AuditLog)
            .where(AuditLog.org_id == current_user.org_id)
            .order_by(AuditLog.sequence_number.asc())
        )
    ).scalars().all()
    if not rows:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No audit log entries available to tamper",
        )

    target = rows[len(rows) // 2]
    if target.id not in _DEMO_TAMPER_BACKUP:
        _DEMO_TAMPER_BACKUP[target.id] = target.risk_score

    tampered_score = 0 if target.risk_score != 0 else 99
    await db.execute(
        text("UPDATE audit_logs SET risk_score = :score WHERE id = :id"),
        {"score": tampered_score, "id": target.id},
    )
    await db.commit()
    return {
        "tampered": True,
        "record_id": target.id,
        "sequence_number": target.sequence_number,
        "original_risk_score": _DEMO_TAMPER_BACKUP[target.id],
        "new_risk_score": tampered_score,
        "message": (
            f"Simulated SQL tampering on block #{target.sequence_number}. "
            "Run Verify Hash Chain Integrity to detect it."
        ),
    }


@router.post("/demo/restore")
async def demo_restore_tamper(
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.SECURITY_ANALYST)),
    db: AsyncSession = Depends(get_db),
) -> dict:
    """Restore any rows modified by demo_simulate_tamper."""
    settings = get_settings()
    if settings.APP_ENV == "production":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Tamper simulation is disabled in production",
        )

    restored_count = 0
    for record_id, orig_score in list(_DEMO_TAMPER_BACKUP.items()):
        await db.execute(
            text("UPDATE audit_logs SET risk_score = :score WHERE id = :id"),
            {"score": orig_score, "id": record_id},
        )
        _DEMO_TAMPER_BACKUP.pop(record_id, None)
        restored_count += 1
    await db.commit()
    return {
        "restored": restored_count,
        "message": f"Restored {restored_count} audit record(s) to original state.",
    }
