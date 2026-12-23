"""Team CRUD and RBAC enforcement tests."""

from __future__ import annotations

from httpx import AsyncClient

from app.tests.conftest import auth_headers, register_user


async def test_admin_team_crud_and_duplicate_slug(client: AsyncClient) -> None:
    admin = await register_user(client, email="admin@teams.io", role="admin")
    headers = auth_headers(admin["access_token"])

    create = await client.post(
        "/api/v1/teams",
        headers=headers,
        json={
            "name": "Platform AI",
            "slug": "platform-ai",
            "monthly_budget_usd": 1200.0,
            "monthly_token_limit": 10_000_000,
            "rpm_limit": 240,
            "primary_provider": "mock",
            "fallback_provider": "mock",
        },
    )
    assert create.status_code == 201
    team = create.json()
    assert team["slug"] == "platform-ai"

    dup = await client.post(
        "/api/v1/teams",
        headers=headers,
        json={"name": "Duplicate", "slug": "platform-ai"},
    )
    assert dup.status_code == 409

    listing = await client.get("/api/v1/teams", headers=headers)
    assert listing.status_code == 200
    assert len(listing.json()) == 1

    patch = await client.patch(
        f"/api/v1/teams/{team['id']}",
        headers=headers,
        json={"monthly_budget_usd": 2500.0},
    )
    assert patch.status_code == 200
    assert patch.json()["monthly_budget_usd"] == 2500.0

    delete = await client.delete(f"/api/v1/teams/{team['id']}", headers=headers)
    assert delete.status_code == 204


async def test_developer_cannot_mutate_teams(client: AsyncClient) -> None:
    dev = await register_user(client, email="dev@teams.io", role="developer")
    headers = auth_headers(dev["access_token"])

    forbidden = await client.post(
        "/api/v1/teams",
        headers=headers,
        json={"name": "Blocked Team", "slug": "blocked-team"},
    )
    assert forbidden.status_code == 403

    allowed_read = await client.get("/api/v1/teams", headers=headers)
    assert allowed_read.status_code == 200
