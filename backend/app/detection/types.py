"""Shared types for the PromptShield detection engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class EntityCategory(StrEnum):
    SECRET = "secret"
    PII = "pii"
    INJECTION = "injection"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass(frozen=True, slots=True)
class Finding:
    """A single detected entity span inside input text."""

    entity_type: str
    category: EntityCategory
    severity: Severity
    start: int
    end: int
    value: str
    confidence: float = 1.0
    description: str = ""

    def to_safe_dict(self) -> dict:
        """Serialize metadata without exposing the raw secret/PII value."""
        return {
            "entity_type": self.entity_type,
            "category": self.category.value,
            "severity": self.severity.value,
            "start": self.start,
            "end": self.end,
            "length": self.end - self.start,
            "confidence": round(self.confidence, 2),
            "description": self.description,
        }


@dataclass(frozen=True, slots=True)
class InjectionSignal:
    """An individual weighted signal contributing to prompt injection risk score."""

    rule_id: str
    label: str
    category: str
    weight: int
    matched_snippet: str
    decoded_from: str | None = None

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "label": self.label,
            "category": self.category,
            "weight": self.weight,
            "matched_snippet": self.matched_snippet[:120],
            "decoded_from": self.decoded_from,
        }


@dataclass(slots=True)
class InspectionResult:
    """Full result of running the pre-request or post-response inspection pipeline."""

    original_length: int
    redacted_text: str
    risk_score: int
    findings: list[Finding] = field(default_factory=list)
    injection_signals: list[InjectionSignal] = field(default_factory=list)
    placeholders: dict[str, str] = field(default_factory=dict)  # placeholder -> entity_type
    latency_ms: float = 0.0

    @property
    def entity_types(self) -> set[str]:
        return {f.entity_type for f in self.findings}

    @property
    def categories(self) -> set[str]:
        cats = {f.category.value for f in self.findings}
        if self.injection_signals or self.risk_score > 0:
            cats.add(EntityCategory.INJECTION.value)
        return cats

    @property
    def has_secrets(self) -> bool:
        return any(f.category == EntityCategory.SECRET for f in self.findings)

    @property
    def has_pii(self) -> bool:
        return any(f.category == EntityCategory.PII for f in self.findings)

    def safe_findings_summary(self) -> list[dict]:
        """Return safe, redacted finding metadata suitable for audit logs."""
        summary = [f.to_safe_dict() for f in self.findings]
        for sig in self.injection_signals:
            summary.append(
                {
                    "entity_type": f"INJECTION_{sig.rule_id.upper()}",
                    "category": EntityCategory.INJECTION.value,
                    "severity": "critical" if sig.weight >= 35 else "high",
                    "weight": sig.weight,
                    "description": sig.label,
                }
            )
        return summary
