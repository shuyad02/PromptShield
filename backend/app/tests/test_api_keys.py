"""Virtual API key (`ps_live_...`) lifecycle, hashing, revocation, and RBAC tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi import HTTPException
from fastapi.security import HTTPAuthorizationCredentials
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_virtual_api_key
from app.core.security import sha256_hex
from app.models.api_key import VirtualAPIKey
from app.tests.conftest import auth_headers, register_user


async def test_create_list_update_revoke_virtual_key(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin = await register_user(client, email="admin@keys.io", role="admin")
    headers = auth_headers(admin["access_token"])

    team_resp = await client.post(
        "/api/v1/teams",
        headers=headers,
        json={"name": "AppSec", "slug": "appsec"},
    )
    team_id = team_resp.json()["id"]

    created = await client.post(
        "/api/v1/keys",
        headers=headers,
        json={
            "name": "Internal Copilot",
            "team_id": team_id,
            "environment": "production",
            "rpm_limit": 90,
            "monthly_budget_usd": 350.0,
        },
    )
    assert created.status_code == 201
    key_data = created.json()
    raw_key = key_data["api_key"]
    assert raw_key.startswith("ps_live_")
    assert key_data["key_prefix"] == raw_key[:16]

    # DB stores ONLY the SHA-256 hash, never the raw key
    db_row = (
        await db_session.execute(select(VirtualAPIKey).where(VirtualAPIKey.id == key_data["id"]))
    ).scalar_one()
    assert db_row.key_hash == sha256_hex(raw_key)
    assert db_row.key_hash != raw_key

    # Listing keys never returns plaintext api_key
    listed = await client.get("/api/v1/keys", headers=headers)
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert "api_key" not in listed.json()[0]

    # Virtual key dependency authenticates the raw key
    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=raw_key)
    authed_key = await get_virtual_api_key(credentials=creds, db=db_session)
    assert authed_key.id == key_data["id"]
    assert authed_key.last_used_at is not None

    # Update limits
    updated = await client.patch(
        f"/api/v1/keys/{key_data['id']}",
        headers=headers,
        json={"rpm_limit": 150},
    )
    assert updated.status_code == 200
    assert updated.json()["rpm_limit"] == 150

    # Revoke key
    revoked = await client.post(f"/api/v1/keys/{key_data['id']}/revoke", headers=headers)
    assert revoked.status_code == 200
    assert revoked.json()["is_active"] is False

    # Revoked key is rejected by proxy auth dependency
    try:
        await get_virtual_api_key(credentials=creds, db=db_session)
        raise AssertionError("Revoked key should have raised HTTPException")
    except HTTPException as exc:
        assert exc.status_code == 401


async def test_expired_virtual_key_is_rejected(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    admin = await register_user(client, email="admin@expiry.io", role="admin")
    headers = auth_headers(admin["access_token"])

    team_resp = await client.post(
        "/api/v1/teams", headers=headers, json={"name": "QA", "slug": "qa"}
    )
    team_id = team_resp.json()["id"]

    expired_time = (datetime.now(UTC) - timedelta(hours=1)).isoformat()
    created = await client.post(
        "/api/v1/keys",
        headers=headers,
        json={"name": "Expired Key", "team_id": team_id, "expires_at": expired_time},
    )
    assert created.status_code == 201
    raw_key = created.json()["api_key"]

    creds = HTTPAuthorizationCredentials(scheme="Bearer", credentials=raw_key)
    try:
        await get_virtual_api_key(credentials=creds, db=db_session)
        raise AssertionError("Expired key should have raised HTTPException")
    except HTTPException as exc:
        assert exc.status_code == 401
        assert "expired" in exc.detail.lower()


async def test_developer_cannot_issue_virtual_keys(client: AsyncClient) -> None:
    dev = await register_user(client, email="dev@keys.io", role="developer")
    resp = await client.post(
        "/api/v1/keys",
        headers=auth_headers(dev["access_token"]),
        json={"name": "Unauthorized Key", "team_id": "non-existent"},
    )
    assert resp.status_code == 403
