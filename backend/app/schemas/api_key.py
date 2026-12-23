"""Virtual PromptShield API key schemas (raw key returned ONCE on creation)."""

from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Environment = Literal["production", "staging", "development"]


class VirtualKeyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    team_id: str
    environment: Environment = "production"
    scopes: list[str] = Field(default_factory=lambda: ["proxy:chat", "proxy:models"])
    allowed_models: list[str] = Field(default_factory=lambda: ["*"])
    allow_rehydration: bool = True
    rpm_limit: int = Field(default=60, ge=1, le=100_000)
    monthly_budget_usd: float = Field(default=100.0, ge=0)
    monthly_token_limit: int = Field(default=1_000_000, ge=1000)
    expires_at: datetime | None = None


class VirtualKeyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    allowed_models: list[str] | None = None
    allow_rehydration: bool | None = None
    rpm_limit: int | None = Field(default=None, ge=1, le=100_000)
    monthly_budget_usd: float | None = Field(default=None, ge=0)
    monthly_token_limit: int | None = Field(default=None, ge=1000)


class VirtualKeyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    team_id: str
    name: str
    key_prefix: str
    environment: str
    scopes: list[str]
    allowed_models: list[str]
    allow_rehydration: bool
    rpm_limit: int
    monthly_budget_usd: float
    monthly_token_limit: int
    expires_at: datetime | None = None
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None
    is_active: bool
    created_at: datetime
    updated_at: datetime


class VirtualKeyCreatedResponse(VirtualKeyResponse):
    """Returned exactly once upon creation. Store `api_key` securely."""

    api_key: str
