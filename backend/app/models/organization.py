"""Organization and Team models."""

from __future__ import annotations

from sqlalchemy import Float, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin


class Organization(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "organizations"

    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), unique=True, index=True, nullable=False)

    teams: Mapped[list[Team]] = relationship(
        back_populates="organization", cascade="all, delete-orphan"
    )
    users: Mapped[list[User]] = relationship(  # noqa: F821
        back_populates="organization", cascade="all, delete-orphan"
    )


class Team(UUIDPrimaryKeyMixin, TimestampMixin, Base):
    __tablename__ = "teams"
    __table_args__ = (UniqueConstraint("org_id", "slug", name="uq_teams_org_slug"),)

    org_id: Mapped[str] = mapped_column(
        String(36), ForeignKey("organizations.id", ondelete="CASCADE"), index=True, nullable=False
    )
    name: Mapped[str] = mapped_column(String(120), nullable=False)
    slug: Mapped[str] = mapped_column(String(80), index=True, nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)

    # Team-level budget & routing defaults
    monthly_budget_usd: Mapped[float] = mapped_column(Float, default=500.0, nullable=False)
    monthly_token_limit: Mapped[int] = mapped_column(Integer, default=5_000_000, nullable=False)
    rpm_limit: Mapped[int] = mapped_column(Integer, default=120, nullable=False)
    primary_provider: Mapped[str] = mapped_column(String(32), default="mock", nullable=False)
    fallback_provider: Mapped[str] = mapped_column(String(32), default="mock", nullable=False)

    organization: Mapped[Organization] = relationship(back_populates="teams")
    api_keys: Mapped[list[VirtualAPIKey]] = relationship(  # noqa: F821
        back_populates="team", cascade="all, delete-orphan"
    )
