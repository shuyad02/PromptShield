"""OpenAI-compatible HTTP/SSE streaming reverse proxy endpoints (`/v1/*`)."""

from __future__ import annotations

import fnmatch
import json
import time
from collections.abc import AsyncIterator
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_virtual_api_key
from app.api.v1.policies import load_org_policy_rules
from app.core.database import get_db
from app.core.logging import request_id_ctx
from app.detection import inspect_messages
from app.detection.vault import RedactionVault
from app.models.api_key import VirtualAPIKey
from app.models.organization import Team
from app.models.usage import UsageRecord
from app.policies import PolicyAction, evaluate_policies
from app.proxy.cache import build_cache_key, get_response_cache
from app.proxy.pricing import (
    AVAILABLE_MODELS,
    calculate_cost_usd,
    estimate_messages_tokens,
    estimate_tokens,
)
from app.proxy.providers import ProviderError
from app.proxy.rate_limiter import get_rate_limiter
from app.proxy.router import get_provider_router
from app.services.alerts import send_security_alert
from app.services.audit_ledger import append_audit_entry
from app.services.metrics import record_proxy_metrics

router = APIRouter(prefix="/v1", tags=["openai-proxy"])


class ChatMessage(BaseModel):
    role: str
    content: str | list[dict[str, Any]] = ""


class ChatCompletionRequest(BaseModel):
    model: str = "mock-shield-1"
    messages: list[ChatMessage] = Field(min_length=1)
    stream: bool = False
    temperature: float | None = Field(default=None, ge=0.0, le=2.0)
    max_tokens: int | None = Field(default=None, ge=1)


def _model_allowed(model: str, allowed_patterns: list[str]) -> bool:
    if not allowed_patterns:
        return True
    return any(fnmatch.fnmatch(model.lower(), pat.lower()) for pat in allowed_patterns)


def _rehydrate_chunk_text(
    chunk_text: str,
    pending: str,
    vault: RedactionVault,
    *,
    flush: bool = False,
) -> tuple[str, str]:
    """Re-hydrate placeholders cleanly even when split across SSE chunk boundaries."""
    combined = pending + chunk_text
    if flush or "<" not in combined:
        return vault.rehydrate(combined), ""

    last_lt = combined.rfind("<")
    last_gt = combined.rfind(">")
    if last_lt > last_gt and (len(combined) - last_lt) <= 48:
        # Hold back potential incomplete placeholder like "<SECRET_AWS_"
        safe_prefix = combined[:last_lt]
        tail = combined[last_lt:]
        return vault.rehydrate(safe_prefix), tail
    return vault.rehydrate(combined), ""


@router.get("/models")
async def list_models(
    api_key: VirtualAPIKey = Depends(get_virtual_api_key),
) -> dict[str, Any]:
    """OpenAI-compatible models list scoped to the virtual API key."""
    data = [
        {"id": m["id"], "object": "model", "owned_by": m["owned_by"]}
        for m in AVAILABLE_MODELS
        if _model_allowed(m["id"], api_key.allowed_models)
    ]
    return {"object": "list", "data": data}


@router.post("/chat/completions")
async def chat_completions(
    payload: ChatCompletionRequest,
    request: Request,
    api_key: VirtualAPIKey = Depends(get_virtual_api_key),
    db: AsyncSession = Depends(get_db),
):
    """OpenAI-compatible chat completion endpoint with full PromptShield inspection pipeline."""
    start = time.perf_counter()
    req_id = request_id_ctx.get() or request.headers.get("X-Request-ID") or "unknown"

    # 1. Model allow-list enforcement
    if not _model_allowed(payload.model, api_key.allowed_models):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Model '{payload.model}' is not allowed for this virtual API key",
        )

    # 2. Sliding-window RPM rate limit check
    limiter = get_rate_limiter()
    rpm_res = await limiter.check_rpm(api_key.id, api_key.rpm_limit)
    if not rpm_res.allowed:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            headers={
                "Retry-After": str(rpm_res.retry_after_seconds),
                "X-RateLimit-Limit": str(rpm_res.limit),
                "X-RateLimit-Remaining": "0",
            },
            content={
                "error": {
                    "code": "RATE_LIMIT_EXCEEDED",
                    "message": (
                        f"Rate limit exceeded ({rpm_res.limit} RPM). "
                        f"Retry after {rpm_res.retry_after_seconds}s."
                    ),
                    "request_id": req_id,
                }
            },
        )

    # 3. Monthly token & USD budget check
    budget_res = await limiter.check_budget(
        api_key.id, api_key.monthly_token_limit, api_key.monthly_budget_usd
    )
    if not budget_res.allowed:
        return JSONResponse(
            status_code=status.HTTP_402_PAYMENT_REQUIRED,
            content={
                "error": {
                    "code": "BUDGET_EXCEEDED",
                    "message": "Monthly token or USD budget exceeded for this virtual API key.",
                    "used_tokens": budget_res.used_tokens,
                    "limit_tokens": budget_res.limit_tokens,
                    "used_usd": budget_res.used_usd,
                    "limit_usd": budget_res.limit_usd,
                    "request_id": req_id,
                }
            },
        )

    # 4. Load team routing config
    team_result = await db.execute(select(Team).where(Team.id == api_key.team_id))
    team = team_result.scalar_one_or_none()
    primary_provider = team.primary_provider if team else "mock"
    fallback_provider = team.fallback_provider if team else "mock"

    # 5. Pre-request inspection & redaction
    raw_messages = [m.model_dump() for m in payload.messages]
    redacted_messages, inspection, vault = inspect_messages(raw_messages)
    rules = await load_org_policy_rules(db, api_key.org_id)
    decision = evaluate_policies(
        inspection,
        rules,
        model=payload.model,
        environment=api_key.environment,
        team_id=api_key.team_id,
    )

    redacted_count = len(vault)
    security_headers = {
        "X-PromptShield-Action": decision.action.value,
        "X-PromptShield-Risk-Score": str(inspection.risk_score),
        "X-PromptShield-Redacted-Count": str(redacted_count),
    }

    if decision.action == PolicyAction.BLOCK:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        secret_cnt = sum(1 for f in inspection.findings if f.category.value == "secret")
        pii_cnt = sum(1 for f in inspection.findings if f.category.value == "pii")
        await append_audit_entry(
            db,
            org_id=api_key.org_id,
            team_id=api_key.team_id,
            api_key_id=api_key.id,
            request_id=req_id,
            event_type="chat_completion",
            action_taken="BLOCK",
            model=payload.model,
            provider="blocked",
            risk_score=inspection.risk_score,
            findings_summary=inspection.safe_findings_summary(),
            triggered_policies=decision.triggered_policies,
            redacted_prompt=inspection.redacted_text[:2000],
            latency_ms=latency_ms,
            estimated_cost_usd=0.0,
        )
        await db.commit()
        record_proxy_metrics(
            action="BLOCK",
            provider="blocked",
            model=payload.model,
            status_code=403,
            latency_ms=latency_ms,
            secret_count=secret_cnt,
            pii_count=pii_cnt,
        )
        await send_security_alert(
            title="PromptShield Blocked High-Risk Prompt",
            severity="critical" if inspection.risk_score >= 65 else "high",
            risk_score=inspection.risk_score,
            model=payload.model,
            request_id=req_id,
            triggered_policies=decision.triggered_policies,
            redacted_preview=inspection.redacted_text[:240],
        )
        vault.clear()
        return JSONResponse(
            status_code=status.HTTP_403_FORBIDDEN,
            headers=security_headers,
            content={
                "error": {
                    "code": "PROMPTSHIELD_BLOCKED",
                    "message": decision.reason,
                    "risk_score": inspection.risk_score,
                    "triggered_policies": decision.triggered_policies,
                    "findings": inspection.safe_findings_summary(),
                    "request_id": req_id,
                }
            },
        )

    # Forward redacted messages whenever secrets/PII were detected
    upstream_messages = redacted_messages if redacted_count > 0 else raw_messages
    upstream_payload: dict[str, Any] = {
        "model": payload.model,
        "messages": upstream_messages,
        "stream": payload.stream,
    }
    if payload.temperature is not None:
        upstream_payload["temperature"] = payload.temperature
    if payload.max_tokens is not None:
        upstream_payload["max_tokens"] = payload.max_tokens

    router_svc = get_provider_router()
    prompt_tokens_est = estimate_messages_tokens(upstream_messages)

    # --- Streaming SSE Path ---
    if payload.stream:
        try:
            stream_gen, provider_used, failover = await router_svc.stream_chat_completion(
                upstream_payload,
                primary=primary_provider,
                fallback=fallback_provider,
            )
        except ProviderError as exc:
            vault.clear()
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

        async def _sse_wrapper() -> AsyncIterator[str]:
            pending = ""
            completion_chars = 0
            try:
                async for line in stream_gen:
                    if not line.startswith("data:"):
                        continue
                    data_str = line[len("data:") :].strip()
                    if data_str == "[DONE]":
                        if pending and api_key.allow_rehydration:
                            flushed, _ = _rehydrate_chunk_text("", pending, vault, flush=True)
                            pending = ""
                            if flushed:
                                flush_evt = {
                                    "object": "chat.completion.chunk",
                                    "model": payload.model,
                                    "choices": [
                                        {
                                            "index": 0,
                                            "delta": {"content": flushed},
                                            "finish_reason": None,
                                        }
                                    ],
                                }
                                yield f"data: {json.dumps(flush_evt)}\n\n"
                        yield "data: [DONE]\n\n"
                        break

                    try:
                        chunk_obj = json.loads(data_str)
                    except json.JSONDecodeError:
                        yield line
                        continue

                    choices = chunk_obj.get("choices") or []
                    if choices:
                        delta = choices[0].get("delta") or {}
                        content = delta.get("content")
                        if isinstance(content, str) and content:
                            completion_chars += len(content)
                            if api_key.allow_rehydration and len(vault) > 0:
                                out_text, pending = _rehydrate_chunk_text(
                                    content, pending, vault
                                )
                                delta["content"] = out_text
                    yield f"data: {json.dumps(chunk_obj)}\n\n"
            finally:
                completion_tokens = max(1, completion_chars // 4)
                total_tokens = prompt_tokens_est + completion_tokens
                cost = calculate_cost_usd(payload.model, prompt_tokens_est, completion_tokens)
                latency_ms = round((time.perf_counter() - start) * 1000, 2)
                await limiter.record_usage(api_key.id, total_tokens, cost)
                db.add(
                    UsageRecord(
                        org_id=api_key.org_id,
                        team_id=api_key.team_id,
                        api_key_id=api_key.id,
                        request_id=req_id,
                        provider=provider_used,
                        model=payload.model,
                        prompt_tokens=prompt_tokens_est,
                        completion_tokens=completion_tokens,
                        total_tokens=total_tokens,
                        cost_usd=cost,
                        latency_ms=latency_ms,
                        status_code=200,
                    )
                )
                secret_cnt = sum(1 for f in inspection.findings if f.category.value == "secret")
                pii_cnt = sum(1 for f in inspection.findings if f.category.value == "pii")
                await append_audit_entry(
                    db,
                    org_id=api_key.org_id,
                    team_id=api_key.team_id,
                    api_key_id=api_key.id,
                    request_id=req_id,
                    event_type="chat_completion_stream",
                    action_taken=decision.action.value,
                    model=payload.model,
                    provider=provider_used,
                    risk_score=inspection.risk_score,
                    findings_summary=inspection.safe_findings_summary(),
                    triggered_policies=decision.triggered_policies,
                    redacted_prompt=inspection.redacted_text[:2000],
                    latency_ms=latency_ms,
                    estimated_cost_usd=cost,
                )
                await db.commit()
                record_proxy_metrics(
                    action=decision.action.value,
                    provider=provider_used,
                    model=payload.model,
                    status_code=200,
                    latency_ms=latency_ms,
                    total_tokens=total_tokens,
                    cost_usd=cost,
                    secret_count=secret_cnt,
                    pii_count=pii_cnt,
                )
                vault.clear()

        headers = {
            **security_headers,
            "X-PromptShield-Provider": provider_used,
            "X-PromptShield-Failover": str(failover).lower(),
            "X-RateLimit-Limit": str(rpm_res.limit),
            "X-RateLimit-Remaining": str(rpm_res.remaining),
            "Cache-Control": "no-cache",
            "X-Accel-Buffering": "no",
        }
        return StreamingResponse(_sse_wrapper(), media_type="text/event-stream", headers=headers)

    # --- Standard JSON Path (with sanitized response cache) ---
    cache_svc = get_response_cache()
    bypass_cache = request.headers.get("X-PromptShield-No-Cache", "").lower() in {
        "1",
        "true",
        "yes",
    }
    cache_key = build_cache_key(
        org_id=api_key.org_id,
        model=payload.model,
        messages=upstream_messages,
        temperature=payload.temperature,
    )
    cache_status = "BYPASS" if bypass_cache else "MISS"
    cached_body = None if bypass_cache else await cache_svc.get(cache_key)

    if cached_body is not None:
        cache_status = "HIT"
        body = json.loads(json.dumps(cached_body))
        provider_used = "cache"
        failover_triggered = False
    else:
        try:
            route_res = await router_svc.chat_completion(
                upstream_payload,
                primary=primary_provider,
                fallback=fallback_provider,
            )
        except ProviderError as exc:
            vault.clear()
            raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
        body = route_res.response
        provider_used = route_res.provider_used
        failover_triggered = route_res.failover_triggered
        if not bypass_cache:
            await cache_svc.set(cache_key, body)

    try:
        if api_key.allow_rehydration and len(vault) > 0:
            for choice in body.get("choices") or []:
                msg = choice.get("message")
                if isinstance(msg, dict) and isinstance(msg.get("content"), str):
                    msg["content"] = vault.rehydrate(msg["content"])

        usage = body.get("usage") or {}
        prompt_tokens = int(usage.get("prompt_tokens") or prompt_tokens_est)
        completion_tokens = int(
            usage.get("completion_tokens")
            or estimate_tokens(
                body.get("choices", [{}])[0].get("message", {}).get("content", "")
            )
        )
        total_tokens = prompt_tokens + completion_tokens
        cost = (
            0.0
            if cache_status == "HIT"
            else calculate_cost_usd(payload.model, prompt_tokens, completion_tokens)
        )
        latency_ms = round((time.perf_counter() - start) * 1000, 2)

        await limiter.record_usage(api_key.id, total_tokens, cost)
        db.add(
            UsageRecord(
                org_id=api_key.org_id,
                team_id=api_key.team_id,
                api_key_id=api_key.id,
                request_id=req_id,
                provider=provider_used,
                model=payload.model,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                total_tokens=total_tokens,
                cost_usd=cost,
                latency_ms=latency_ms,
                status_code=200,
            )
        )
        secret_cnt = sum(1 for f in inspection.findings if f.category.value == "secret")
        pii_cnt = sum(1 for f in inspection.findings if f.category.value == "pii")
        await append_audit_entry(
            db,
            org_id=api_key.org_id,
            team_id=api_key.team_id,
            api_key_id=api_key.id,
            request_id=req_id,
            event_type="chat_completion",
            action_taken=decision.action.value,
            model=payload.model,
            provider=provider_used,
            risk_score=inspection.risk_score,
            findings_summary=inspection.safe_findings_summary(),
            triggered_policies=decision.triggered_policies,
            redacted_prompt=inspection.redacted_text[:2000],
            latency_ms=latency_ms,
            estimated_cost_usd=cost,
        )
        await db.commit()
        record_proxy_metrics(
            action=decision.action.value,
            provider=provider_used,
            model=payload.model,
            status_code=200,
            latency_ms=latency_ms,
            total_tokens=total_tokens,
            cost_usd=cost,
            secret_count=secret_cnt,
            pii_count=pii_cnt,
        )
    finally:
        vault.clear()

    headers = {
        **security_headers,
        "X-PromptShield-Provider": provider_used,
        "X-PromptShield-Cache": cache_status,
        "X-PromptShield-Failover": str(failover_triggered).lower(),
        "X-PromptShield-Latency-Ms": str(latency_ms),
        "X-RateLimit-Limit": str(rpm_res.limit),
        "X-RateLimit-Remaining": str(rpm_res.remaining),
    }
    return JSONResponse(status_code=200, content=body, headers=headers)
