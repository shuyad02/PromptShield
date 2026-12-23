"""Ephemeral per-request Smart Redaction & Re-hydration Vault.

Raw secret/PII values live ONLY inside memory for the lifetime of a single request
and are never logged or serialized to audit records.
"""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field

from app.detection.types import Finding

_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


@dataclass(slots=True)
class RedactionVault:
    """Bi-directional ephemeral mapping between placeholders and original values."""

    _placeholder_to_value: dict[str, str] = field(default_factory=dict)
    _value_to_placeholder: dict[str, str] = field(default_factory=dict)
    _placeholder_to_type: dict[str, str] = field(default_factory=dict)
    _counters: dict[str, int] = field(default_factory=lambda: defaultdict(int))

    def register(self, entity_type: str, value: str) -> str:
        """Return a deterministic placeholder for (entity_type, value)."""
        existing = self._value_to_placeholder.get(value)
        if existing is not None:
            return existing
        self._counters[entity_type] += 1
        placeholder = f"<{entity_type}_{self._counters[entity_type]}>"
        self._value_to_placeholder[value] = placeholder
        self._placeholder_to_value[placeholder] = value
        self._placeholder_to_type[placeholder] = entity_type
        return placeholder

    def rehydrate(self, text: str) -> str:
        """Restore placeholders back to their original values in a single regex pass."""
        if not self._placeholder_to_value or not text:
            return text
        pattern = re.compile(
            "|".join(re.escape(ph) for ph in self._placeholder_to_value.keys())
        )
        return pattern.sub(lambda m: self._placeholder_to_value[m.group(0)], text)

    def placeholder_summary(self) -> dict[str, str]:
        """Return safe placeholder -> entity_type map (NO raw values)."""
        return dict(self._placeholder_to_type)

    def clear(self) -> None:
        """Wipe ephemeral secret mappings immediately after request completion."""
        self._placeholder_to_value.clear()
        self._value_to_placeholder.clear()
        self._placeholder_to_type.clear()
        self._counters.clear()

    def __len__(self) -> int:
        return len(self._placeholder_to_value)


def _dedupe_overlapping(findings: list[Finding]) -> list[Finding]:
    """Resolve overlapping spans by preferring higher severity, then longer span."""
    ordered = sorted(
        findings,
        key=lambda f: (
            -_SEVERITY_RANK.get(f.severity.value, 0),
            -(f.end - f.start),
            f.start,
        ),
    )
    accepted: list[Finding] = []
    for candidate in ordered:
        overlaps = any(
            candidate.start < kept.end and candidate.end > kept.start for kept in accepted
        )
        if not overlaps:
            accepted.append(candidate)
    return sorted(accepted, key=lambda f: f.start)


def redact_text(
    text: str,
    findings: list[Finding],
    vault: RedactionVault | None = None,
) -> tuple[str, RedactionVault, list[Finding]]:
    """Replace all detected entity spans with deterministic placeholders.

    Returns (redacted_text, vault, resolved_findings).
    """
    active_vault = vault if vault is not None else RedactionVault()
    resolved = _dedupe_overlapping(findings)
    if not resolved:
        return text, active_vault, []

    chunks: list[str] = []
    cursor = 0
    for finding in resolved:
        if finding.start < cursor:
            continue
        chunks.append(text[cursor : finding.start])
        placeholder = active_vault.register(finding.entity_type, finding.value)
        chunks.append(placeholder)
        cursor = finding.end
    chunks.append(text[cursor:])
    return "".join(chunks), active_vault, resolved
