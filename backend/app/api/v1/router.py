"""Aggregated API v1 router."""

from fastapi import APIRouter

from app.api.v1 import analytics, api_keys, audit, auth, policies, teams

api_v1_router = APIRouter()
api_v1_router.include_router(auth.router)
api_v1_router.include_router(teams.router)
api_v1_router.include_router(api_keys.router)
api_v1_router.include_router(policies.router)
api_v1_router.include_router(audit.router)
api_v1_router.include_router(analytics.router)
