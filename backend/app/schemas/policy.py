"""Pydantic schemas for Policy Engine CRUD and dry-run simulation."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

PolicyActionLiteral = Literal["ALLOW", "WARN_AND_LOG", "REDACT", "BLOCK"]


class PolicyConditions(BaseModel):
    min_risk_score: int | None = Field(default=None, ge=0, le=100)
    max_risk_score: int | None = Field(default=None, ge=0, le=100)
    entity_types: list[str] | None = None
    categories: list[Literal["secret", "pii", "injection"]] | None = None
    models: list[str] | None = None
    environments: list[str] | None = None


class PolicyCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    team_id: str | None = None
    enabled: bool = True
    priority: int = Field(default=100, ge=1, le=10_000)
    action: PolicyActionLiteral = "WARN_AND_LOG"
    conditions: dict[str, Any] = Field(default_factory=dict)


class PolicyUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=2, max_length=120)
    description: str | None = Field(default=None, max_length=500)
    enabled: bool | None = None
    priority: int | None = Field(default=None, ge=1, le=10_000)
    action: PolicyActionLiteral | None = None
    conditions: dict[str, Any] | None = None


class PolicyResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    org_id: str
    team_id: str | None = None
    name: str
    description: str | None = None
    enabled: bool
    priority: int
    action: str
    conditions: dict[str, Any]
    created_at: datetime
    updated_at: datetime


class SimulateInspectRequest(BaseModel):
    prompt: str = Field(min_length=1, max_length=50_000)
    model: str = "gpt-4o-mini"
    environment: str = "production"
    team_id: str | None = None


class SimulateInspectResponse(BaseModel):
    decision: PolicyActionLiteral
    reason: str
    risk_score: int
    redacted_prompt: str
    findings: list[dict[str, Any]]
    injection_signals: list[dict[str, Any]]
    triggered_policies: list[str]
    placeholders: dict[str, str]
    latency_ms: float
