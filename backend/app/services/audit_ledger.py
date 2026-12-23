"""Tamper-evident SHA-256 hash-chained audit ledger service."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.audit import AuditLog
from app.models.base import utc_now

GENESIS_HASH = "0" * 64


@dataclass(frozen=True, slots=True)
class ChainVerificationResult:
    valid: bool
    checked_entries: int
    last_hash: str
    tampered_record_id: str | None = None
    tampered_sequence_number: int | None = None
    reason: str | None = None
    verified_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "valid": self.valid,
            "checked_entries": self.checked_entries,
            "last_hash": self.last_hash,
            "tampered_record_id": self.tampered_record_id,
            "tampered_sequence_number": self.tampered_sequence_number,
            "reason": self.reason,
            "verified_at": self.verified_at,
        }


def _normalize_timestamp(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    else:
        dt = dt.astimezone(UTC)
    return dt.isoformat(timespec="microseconds")


def canonical_payload(
    *,
    sequence_number: int,
    org_id: str,
    team_id: str | None,
    api_key_id: str | None,
    request_id: str,
    event_type: str,
    action_taken: str,
    model: str | None,
    provider: str | None,
    risk_score: int,
    findings_summary: list[dict],
    triggered_policies: list[str],
    redacted_prompt: str | None,
    latency_ms: float,
    estimated_cost_usd: float,
    created_at: datetime,
) -> dict[str, Any]:
    """Build deterministic canonical dictionary for SHA-256 hashing."""
    return {
        "sequence_number": sequence_number,
        "org_id": org_id,
        "team_id": team_id,
        "api_key_id": api_key_id,
        "request_id": request_id,
        "event_type": event_type,
        "action_taken": action_taken,
        "model": model,
        "provider": provider,
        "risk_score": int(risk_score),
        "findings_summary": findings_summary or [],
        "triggered_policies": triggered_policies or [],
        "redacted_prompt": redacted_prompt,
        "latency_ms": round(float(latency_ms), 4),
        "estimated_cost_usd": round(float(estimated_cost_usd), 8),
        "created_at": _normalize_timestamp(created_at),
    }


def compute_entry_hash(prev_hash: str, payload: dict[str, Any]) -> str:
    """Compute SHA256(prev_hash + canonical_json_payload)."""
    canonical_json = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest_input = f"{prev_hash}{canonical_json}".encode()
    return hashlib.sha256(digest_input).hexdigest()


async def append_audit_entry(
    db: AsyncSession,
    *,
    org_id: str,
    request_id: str,
    event_type: str,
    action_taken: str,
    team_id: str | None = None,
    api_key_id: str | None = None,
    model: str | None = None,
    provider: str | None = None,
    risk_score: int = 0,
    findings_summary: list[dict] | None = None,
    triggered_policies: list[str] | None = None,
    redacted_prompt: str | None = None,
    latency_ms: float = 0.0,
    estimated_cost_usd: float = 0.0,
    created_at: datetime | None = None,
) -> AuditLog:
    """Append a tamper-evident hash-chained audit record.

    Callers MUST pass ONLY redacted prompts and safe finding metadata (never raw secrets).
    """
    latest_result = await db.execute(
        select(AuditLog).order_by(desc(AuditLog.sequence_number)).limit(1)
    )
    latest = latest_result.scalar_one_or_none()

    if latest is None:
        sequence_number = 1
        prev_hash = GENESIS_HASH
    else:
        sequence_number = latest.sequence_number + 1
        prev_hash = latest.entry_hash

    ts = created_at or utc_now()
    safe_findings = findings_summary or []
    safe_policies = triggered_policies or []
    norm_latency = round(float(latency_ms), 4)
    norm_cost = round(float(estimated_cost_usd), 8)

    payload = canonical_payload(
        sequence_number=sequence_number,
        org_id=org_id,
        team_id=team_id,
        api_key_id=api_key_id,
        request_id=request_id,
        event_type=event_type,
        action_taken=action_taken,
        model=model,
        provider=provider,
        risk_score=risk_score,
        findings_summary=safe_findings,
        triggered_policies=safe_policies,
        redacted_prompt=redacted_prompt,
        latency_ms=norm_latency,
        estimated_cost_usd=norm_cost,
        created_at=ts,
    )
    entry_hash = compute_entry_hash(prev_hash, payload)

    record = AuditLog(
        sequence_number=sequence_number,
        org_id=org_id,
        team_id=team_id,
        api_key_id=api_key_id,
        request_id=request_id,
        event_type=event_type,
        action_taken=action_taken,
        model=model,
        provider=provider,
        risk_score=int(risk_score),
        findings_summary=safe_findings,
        triggered_policies=safe_policies,
        redacted_prompt=redacted_prompt,
        latency_ms=norm_latency,
        estimated_cost_usd=norm_cost,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
        created_at=ts,
    )
    db.add(record)
    await db.flush()
    return record


async def verify_audit_chain(db: AsyncSession) -> ChainVerificationResult:
    """Replay the entire global audit hash chain and pinpoint any tampered or deleted row."""
    result = await db.execute(select(AuditLog).order_by(AuditLog.sequence_number.asc()))
    rows = list(result.scalars().all())
    now_iso = _normalize_timestamp(utc_now())

    expected_prev_hash = GENESIS_HASH
    expected_seq = 1

    for row in rows:
        if row.sequence_number != expected_seq:
            return ChainVerificationResult(
                valid=False,
                checked_entries=expected_seq - 1,
                last_hash=expected_prev_hash,
                tampered_record_id=row.id,
                tampered_sequence_number=row.sequence_number,
                reason=(
                    f"Sequence gap detected: expected #{expected_seq}, "
                    f"found #{row.sequence_number} (possible row deletion)"
                ),
                verified_at=now_iso,
            )

        if row.prev_hash != expected_prev_hash:
            return ChainVerificationResult(
                valid=False,
                checked_entries=expected_seq - 1,
                last_hash=expected_prev_hash,
                tampered_record_id=row.id,
                tampered_sequence_number=row.sequence_number,
                reason="Chain link broken: prev_hash does not match preceding entry_hash",
                verified_at=now_iso,
            )

        payload = canonical_payload(
            sequence_number=row.sequence_number,
            org_id=row.org_id,
            team_id=row.team_id,
            api_key_id=row.api_key_id,
            request_id=row.request_id,
            event_type=row.event_type,
            action_taken=row.action_taken,
            model=row.model,
            provider=row.provider,
            risk_score=row.risk_score,
            findings_summary=row.findings_summary or [],
            triggered_policies=row.triggered_policies or [],
            redacted_prompt=row.redacted_prompt,
            latency_ms=row.latency_ms,
            estimated_cost_usd=row.estimated_cost_usd,
            created_at=row.created_at,
        )
        recomputed = compute_entry_hash(row.prev_hash, payload)
        if recomputed != row.entry_hash:
            return ChainVerificationResult(
                valid=False,
                checked_entries=expected_seq - 1,
                last_hash=expected_prev_hash,
                tampered_record_id=row.id,
                tampered_sequence_number=row.sequence_number,
                reason="Hash mismatch: audit record payload was altered after creation",
                verified_at=now_iso,
            )

        expected_prev_hash = row.entry_hash
        expected_seq += 1

    return ChainVerificationResult(
        valid=True,
        checked_entries=len(rows),
        last_hash=expected_prev_hash,
        verified_at=now_iso,
    )
