"""Health, readiness, request correlation, and safe error handling tests."""

from __future__ import annotations

from httpx import AsyncClient


async def test_health_check_and_security_headers(client: AsyncClient) -> None:
    resp = await client.get("/health", headers={"X-Request-ID": "req-test-123"})
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["service"] == "PromptShield"
    assert resp.headers["X-Request-ID"] == "req-test-123"
    assert resp.headers["X-Content-Type-Options"] == "nosniff"
    assert resp.headers["X-Frame-Options"] == "DENY"


async def test_readiness_check(client: AsyncClient) -> None:
    resp = await client.get("/ready")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ready"
    assert body["database"] == "ok"
    assert body["redis"] == "in_memory"


async def test_generates_request_id_when_omitted(client: AsyncClient) -> None:
    resp = await client.get("/health")
    assert resp.status_code == 200
    assert len(resp.headers["X-Request-ID"]) >= 16


async def test_validation_error_uses_safe_envelope(client: AsyncClient) -> None:
    resp = await client.post("/api/v1/auth/login", json={"email": "not-an-email"})
    assert resp.status_code == 422
    body = resp.json()
    assert body["error"]["code"] == "VALIDATION_ERROR"
    assert body["error"]["request_id"]
    assert "traceback" not in str(body).lower()
