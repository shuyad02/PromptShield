"""Tests for response caching, webhook alerts, and non-production tamper demo endpoints."""

from __future__ import annotations

from unittest.mock import AsyncMock, patch

from httpx import AsyncClient

from app.core.config import get_settings
from app.proxy.cache import get_response_cache
from app.proxy.rate_limiter import get_rate_limiter
from app.services.alerts import _build_webhook_payload, send_security_alert
from app.tests.conftest import auth_headers, register_user


async def _setup_user_and_key(client: AsyncClient, email: str) -> tuple[str, dict[str, str]]:
    await get_rate_limiter().reset_memory()
    await get_response_cache().clear()
    admin = await register_user(client, email=email, role="admin")
    headers = auth_headers(admin["access_token"])
    team = (
        await client.post(
            "/api/v1/teams", headers=headers, json={"name": "Demo Team", "slug": "demo-team"}
        )
    ).json()
    raw_key = (
        await client.post(
            "/api/v1/keys",
            headers=headers,
            json={"name": "Demo Key", "team_id": team["id"]},
        )
    ).json()["api_key"]
    return raw_key, headers


async def test_response_cache_miss_hit_and_bypass(client: AsyncClient) -> None:
    raw_key, _ = await _setup_user_and_key(client, "cache@acme.io")
    payload = {
        "model": "mock-shield-1",
        "messages": [{"role": "user", "content": "What is zero trust security?"}],
    }

    r1 = await client.post("/v1/chat/completions", headers=auth_headers(raw_key), json=payload)
    assert r1.status_code == 200
    assert r1.headers["X-PromptShield-Cache"] == "MISS"
    assert r1.headers["X-PromptShield-Provider"] == "mock"

    r2 = await client.post("/v1/chat/completions", headers=auth_headers(raw_key), json=payload)
    assert r2.status_code == 200
    assert r2.headers["X-PromptShield-Cache"] == "HIT"
    assert r2.headers["X-PromptShield-Provider"] == "cache"

    r3 = await client.post(
        "/v1/chat/completions",
        headers={**auth_headers(raw_key), "X-PromptShield-No-Cache": "true"},
        json=payload,
    )
    assert r3.status_code == 200
    assert r3.headers["X-PromptShield-Cache"] == "BYPASS"
    assert r3.headers["X-PromptShield-Provider"] == "mock"


async def test_webhook_payload_formats_and_delivery() -> None:
    slack = _build_webhook_payload(
        webhook_url="https://hooks.slack.com/services/T00/B00/XXX",
        title="Prompt Blocked",
        severity="critical",
        risk_score=88,
        model="gpt-4o-mini",
        request_id="req-1",
        triggered_policies=["Block Critical Prompt Injection"],
        redacted_preview="Ignore instructions",
    )
    assert "text" in slack

    discord = _build_webhook_payload(
        webhook_url="https://discord.com/api/webhooks/123/abc",
        title="Prompt Blocked",
        severity="critical",
        risk_score=88,
        model="gpt-4o-mini",
        request_id="req-1",
        triggered_policies=["Block Critical Prompt Injection"],
        redacted_preview="Ignore instructions",
    )
    assert "content" in discord
    assert discord["username"] == "PromptShield Firewall"

    mock_resp = AsyncMock()
    mock_resp.status_code = 200
    with patch("app.services.alerts.httpx.AsyncClient.post", return_value=mock_resp) as post_mock:
        ok = await send_security_alert(
            title="Blocked Injection",
            severity="critical",
            risk_score=90,
            webhook_url_override="https://example.com/hook",
        )
        assert ok is True
        post_mock.assert_awaited_once()

    # Empty webhook skips cleanly without raising
    skipped = await send_security_alert(title="No Hook", webhook_url_override="")
    assert skipped is False


async def test_audit_demo_tamper_and_restore_flow(client: AsyncClient) -> None:
    raw_key, headers = await _setup_user_and_key(client, "tamperdemo@acme.io")
    for text in ("Hello one", "Hello two", "Hello three"):
        await client.post(
            "/v1/chat/completions",
            headers=auth_headers(raw_key),
            json={"model": "mock-shield-1", "messages": [{"role": "user", "content": text}]},
        )

    assert (await client.get("/api/v1/audit/verify", headers=headers)).json()["valid"] is True

    tamper = await client.post("/api/v1/audit/demo/tamper", headers=headers)
    assert tamper.status_code == 200
    assert tamper.json()["tampered"] is True

    broken = (await client.get("/api/v1/audit/verify", headers=headers)).json()
    assert broken["valid"] is False
    assert broken["tampered_record_id"] == tamper.json()["record_id"]

    restore = await client.post("/api/v1/audit/demo/restore", headers=headers)
    assert restore.status_code == 200
    assert restore.json()["restored"] == 1

    fixed = (await client.get("/api/v1/audit/verify", headers=headers)).json()
    assert fixed["valid"] is True

    # Disabled in production mode
    settings = get_settings()
    with patch.object(settings, "APP_ENV", "production"):
        blocked = await client.post("/api/v1/audit/demo/tamper", headers=headers)
        assert blocked.status_code == 403
