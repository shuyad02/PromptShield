"""Virtual PromptShield API Key model (ps_live_..., SHA-256 hashed at rest)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class VirtualAPIKey(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "virtual_api_keys"

    org_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    team_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("teams.id", ondelete="CASCADE"), index=True, nullable=False
    )
    created_by_id: Mapped[str | None] = mapped_column(
        String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    name: Mapped[str] = mapped_column(String(120), nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)

    environment: Mapped[str] = mapped_column(String(32), default="production", nullable=False)
    scopes: Mapped[list[str]] = mapped_column(
        JSON, default=lambda: ["proxy:chat", "proxy:models"], nullable=False
    )
    allowed_models: Mapped[list[str]] = mapped_column(JSON, default=lambda: ["*"], nullable=False)
    allow_rehydration: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # Rate limits & token/USD budgets
    rpm_limit: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    monthly_budget_usd: Mapped[float] = mapped_column(Float, default=100.0, nullable=False)
    monthly_token_limit: Mapped[int] = mapped_column(Integer, default=1_000_000, nullable=False)

    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    team: Mapped[Team] = relationship(back_populates="api_keys")  # noqa: F821

    @property
    def is_active(self) -> bool:
        return self.revoked_at is None
