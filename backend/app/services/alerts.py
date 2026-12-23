"""Security webhook alerter (Slack / Discord / generic JSON webhook)."""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from typing import Any

import httpx

from app.core.config import get_settings

logger = logging.getLogger("promptshield.alerts")


def _build_webhook_payload(
    *,
    webhook_url: str,
    title: str,
    severity: str,
    risk_score: int,
    model: str | None,
    request_id: str,
    triggered_policies: list[str],
    redacted_preview: str | None,
) -> dict[str, Any]:
    """Format payload for Slack, Discord, or generic JSON webhook receivers."""
    ts = datetime.now(UTC).isoformat()
    preview = (redacted_preview or "—")[:240]
    policies_str = ", ".join(triggered_policies) if triggered_policies else "N/A"
    summary_text = (
        f"*{title}* ({severity.upper()})\n"
        f"• Risk Score: `{risk_score}/100`\n"
        f"• Model: `{model or 'unknown'}`\n"
        f"• Policies: {policies_str}\n"
        f"• Request ID: `{request_id}`\n"
        f"• Sanitized Preview: `{preview}`"
    )

    if "discord.com/api/webhooks" in webhook_url:
        return {
            "username": "PromptShield Firewall",
            "content": summary_text.replace("*", "**"),
        }
    if "hooks.slack.com" in webhook_url:
        return {"text": summary_text}
    return {
        "source": "promptshield",
        "event": "threat_blocked",
        "severity": severity,
        "title": title,
        "risk_score": risk_score,
        "model": model,
        "request_id": request_id,
        "triggered_policies": triggered_policies,
        "redacted_preview": preview,
        "timestamp": ts,
    }


async def send_security_alert(
    *,
    title: str,
    severity: str = "high",
    risk_score: int = 0,
    model: str | None = None,
    request_id: str = "unknown",
    triggered_policies: list[str] | None = None,
    redacted_preview: str | None = None,
    webhook_url_override: str | None = None,
) -> bool:
    """Send a best-effort security alert to the configured webhook.

    Never raises and never includes unredacted secrets.
    Returns True if delivered (HTTP 2xx), False if skipped or failed.
    """
    settings = get_settings()
    url = (webhook_url_override or settings.ALERT_WEBHOOK_URL or "").strip()
    if not url:
        return False

    payload = _build_webhook_payload(
        webhook_url=url,
        title=title,
        severity=severity,
        risk_score=risk_score,
        model=model,
        request_id=request_id,
        triggered_policies=triggered_policies or [],
        redacted_preview=redacted_preview,
    )
    try:
        async with httpx.AsyncClient(timeout=settings.ALERT_WEBHOOK_TIMEOUT_SECONDS) as client:
            resp = await client.post(url, json=payload)
            if 200 <= resp.status_code < 300:
                logger.info(
                    "Security alert webhook delivered",
                    extra={"request_id": request_id, "status_code": resp.status_code},
                )
                return True
            logger.warning(
                "Security alert webhook returned non-2xx status",
                extra={"request_id": request_id, "status_code": resp.status_code},
            )
            return False
    except httpx.HTTPError as exc:
        logger.warning(
            "Security alert webhook delivery failed",
            extra={"request_id": request_id, "error": str(exc)},
        )
        return False
