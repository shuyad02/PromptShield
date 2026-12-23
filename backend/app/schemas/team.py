"""Team management schemas."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

ProviderName = Literal["mock", "openai", "gemini", "anthropic"]


class TeamCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    slug: str = Field(min_length=2, max_length=80, pattern=r"^[a-z0-9][a-z0-9-]*$")
    description: str | None = Field(default=None, max_length=500)
    monthly_budget_usd: float = Field(default=500.0, ge=0)
    monthly_token_limit: int = Field(default=5_000_000, ge=1000)
    rpm_limit: int = Field(default=120, ge=1, le=100_000)
    primary_provider: ProviderName = "mock"
    fallback_provider: ProviderName = "mock"


class TeamUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    monthly_budget_usd: float | None = Field(default=None, ge=0)
    monthly_token_limit: int | None = Field(default=None, ge=1000)
    rpm_limit: int | None = Field(default=None, ge=1, le=100_000)
    primary_provider: ProviderName | None = None
    fallback_provider: ProviderName | None = None


class TeamResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    name: str
    slug: str
    description: str | None = None
    monthly_budget_usd: float
    monthly_token_limit: int
    rpm_limit: int
    primary_provider: str
    fallback_provider: str
    created_at: datetime
    updated_at: datetime
