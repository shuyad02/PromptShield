"""Unified PromptShield real-time inspection pipeline."""

from __future__ import annotations

import time
from typing import Any

from app.detection.injection import score_prompt_injection
from app.detection.pii import scan_pii
from app.detection.secrets import scan_secrets
from app.detection.types import InspectionResult
from app.detection.vault import RedactionVault, redact_text


def _severity_boost_from_findings(has_secrets: bool, has_critical_pii: bool) -> int:
    boost = 0
    if has_secrets:
        boost += 30
    if has_critical_pii:
        boost += 15
    return boost


def inspect_text(
    text: str,
    *,
    vault: RedactionVault | None = None,
    enable_injection_check: bool = True,
) -> tuple[InspectionResult, RedactionVault]:
    """Run secrets, PII, and prompt injection inspection on a single text string."""
    start = time.perf_counter()

    secret_findings = scan_secrets(text)
    pii_findings = scan_pii(text)
    all_findings = secret_findings + pii_findings

    redacted_text, active_vault, resolved_findings = redact_text(
        text, all_findings, vault=vault
    )

    if enable_injection_check:
        injection_score, injection_signals = score_prompt_injection(text)
    else:
        injection_score, injection_signals = 0, []

    has_secrets = len(secret_findings) > 0
    has_critical_pii = any(f.entity_type in {"CREDIT_CARD", "SSN"} for f in pii_findings)
    combined_risk = min(
        100,
        injection_score + _severity_boost_from_findings(has_secrets, has_critical_pii),
    )

    latency_ms = round((time.perf_counter() - start) * 1000, 3)
    result = InspectionResult(
        original_length=len(text),
        redacted_text=redacted_text,
        risk_score=combined_risk,
        findings=resolved_findings,
        injection_signals=injection_signals,
        placeholders=active_vault.placeholder_summary(),
        latency_ms=latency_ms,
    )
    return result, active_vault


def inspect_messages(
    messages: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], InspectionResult, RedactionVault]:
    """Inspect and redact an OpenAI-compatible messages list using a shared vault."""
    start = time.perf_counter()
    shared_vault = RedactionVault()
    redacted_messages: list[dict[str, Any]] = []
    combined_findings = []
    combined_signals = []
    max_risk = 0
    total_len = 0

    for msg in messages:
        content = msg.get("content", "")
        if not isinstance(content, str):
            redacted_messages.append(msg)
            continue
        res, shared_vault = inspect_text(content, vault=shared_vault)
        total_len += res.original_length
        max_risk = max(max_risk, res.risk_score)
        combined_findings.extend(res.findings)
        combined_signals.extend(res.injection_signals)
        redacted_messages.append({**msg, "content": res.redacted_text})

    elapsed_ms = round((time.perf_counter() - start) * 1000, 3)
    combined_result = InspectionResult(
        original_length=total_len,
        redacted_text="\n".join(
            m.get("content", "") for m in redacted_messages if isinstance(m.get("content"), str)
        ),
        risk_score=max_risk,
        findings=combined_findings,
        injection_signals=combined_signals,
        placeholders=shared_vault.placeholder_summary(),
        latency_ms=elapsed_ms,
    )
    return redacted_messages, combined_result, shared_vault
