"""Auth tests: Argon2id, JWT, rotating refresh cookies, reuse detection, privilege safety."""

from __future__ import annotations

from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import verify_password
from app.models.user import User
from app.tests.conftest import auth_headers, register_user


async def test_register_hashes_password_with_argon2id_and_issues_tokens(
    client: AsyncClient, db_session: AsyncSession
) -> None:
    data = await register_user(client, email="admin@acme.io", role="admin")
    assert data["token_type"] == "bearer"
    assert data["access_token"]
    assert data["user"]["role"] == "admin"
    assert "ps_refresh_token" in client.cookies

    result = await db_session.execute(select(User).where(User.email == "admin@acme.io"))
    user = result.scalar_one()
    assert user.password_hash.startswith("$argon2id$")
    assert verify_password("StrongPass!1234", user.password_hash) is True
    assert verify_password("wrong-password", user.password_hash) is False


async def test_self_register_into_existing_org_cannot_escalate_to_admin(
    client: AsyncClient,
) -> None:
    await register_user(
        client, email="owner@acme.io", organization_name="Shared Corp", role="admin"
    )
    second = await register_user(
        client, email="attacker@acme.io", organization_name="Shared Corp", role="admin"
    )
    assert second["user"]["role"] == "developer"


async def test_duplicate_email_rejected(client: AsyncClient) -> None:
    await register_user(client, email="dup@acme.io")
    resp = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "dup@acme.io",
            "password": "StrongPass!1234",
            "full_name": "Duplicate User",
            "organization_name": "Other Org",
            "role": "admin",
        },
    )
    assert resp.status_code == 409


async def test_login_and_me_endpoint(client: AsyncClient) -> None:
    await register_user(client, email="analyst@acme.io", role="security_analyst")

    bad_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@acme.io", "password": "WrongPassword!"},
    )
    assert bad_login.status_code == 401

    ok_login = await client.post(
        "/api/v1/auth/login",
        json={"email": "analyst@acme.io", "password": "StrongPass!1234"},
    )
    assert ok_login.status_code == 200
    assert ok_login.headers.get("Cache-Control") == "no-store"
    token = ok_login.json()["access_token"]

    me = await client.get("/api/v1/auth/me", headers=auth_headers(token))
    assert me.status_code == 200
    assert me.json()["email"] == "analyst@acme.io"
    assert me.json()["role"] == "security_analyst"


async def test_refresh_token_rotation_and_reuse_detection(client: AsyncClient) -> None:
    await register_user(client, email="rotate@acme.io", role="admin")
    old_cookie = client.cookies.get("ps_refresh_token")
    assert old_cookie is not None

    # Rotate once -> succeeds and issues a new cookie
    rot1 = await client.post("/api/v1/auth/refresh")
    assert rot1.status_code == 200
    new_cookie = client.cookies.get("ps_refresh_token")
    assert new_cookie is not None
    assert new_cookie != old_cookie

    # Replay old revoked cookie -> triggers reuse detection & revokes entire family
    client.cookies.set("ps_refresh_token", old_cookie)
    replayed = await client.post("/api/v1/auth/refresh")
    assert replayed.status_code == 401
    assert "reuse" in replayed.json()["error"]["message"].lower()

    # Even the newer legitimate cookie from the same family is now revoked
    client.cookies.set("ps_refresh_token", new_cookie)
    after_compromise = await client.post("/api/v1/auth/refresh")
    assert after_compromise.status_code == 401


async def test_logout_revokes_session(client: AsyncClient) -> None:
    await register_user(client, email="logout@acme.io", role="admin")
    saved_cookie = client.cookies.get("ps_refresh_token")
    assert saved_cookie is not None

    resp = await client.post("/api/v1/auth/logout")
    assert resp.status_code == 200

    client.cookies.set("ps_refresh_token", saved_cookie)
    refresh_resp = await client.post("/api/v1/auth/refresh")
    assert refresh_resp.status_code == 401
