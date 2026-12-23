"""Configurable Policy Engine returning ALLOW, REDACT, BLOCK, or WARN_AND_LOG."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from app.detection.types import InspectionResult


class PolicyAction(StrEnum):
    ALLOW = "ALLOW"
    WARN_AND_LOG = "WARN_AND_LOG"
    REDACT = "REDACT"
    BLOCK = "BLOCK"


_ACTION_PRECEDENCE = {
    PolicyAction.ALLOW: 0,
    PolicyAction.WARN_AND_LOG: 1,
    PolicyAction.REDACT: 2,
    PolicyAction.BLOCK: 3,
}


@dataclass(frozen=True, slots=True)
class PolicyRule:
    """In-memory representation of an evaluable policy rule."""

    id: str
    name: str
    priority: int
    action: PolicyAction
    conditions: dict[str, Any] = field(default_factory=dict)
    enabled: bool = True
    description: str = ""
    team_id: str | None = None


@dataclass(slots=True)
class PolicyDecision:
    """Outcome of evaluating an inspection result against ordered policy rules."""

    action: PolicyAction
    triggered_policies: list[str] = field(default_factory=list)
    reason: str = "No restrictive policy triggered"

    @property
    def is_blocked(self) -> bool:
        return self.action == PolicyAction.BLOCK

    @property
    def should_redact(self) -> bool:
        return self.action == PolicyAction.REDACT


# Built-in default enterprise policies used when no custom org policies exist
# (or seeded into new organizations).
DEFAULT_POLICIES: list[PolicyRule] = [
    PolicyRule(
        id="default-block-critical-injection",
        name="Block Critical Prompt Injection",
        priority=10,
        action=PolicyAction.BLOCK,
        conditions={"min_risk_score": 65, "categories": ["injection"]},
        description="Blocks requests with high-confidence prompt injection or jailbreak signals.",
    ),
    PolicyRule(
        id="default-block-private-keys",
        name="Block PEM Private Keys",
        priority=20,
        action=PolicyAction.BLOCK,
        conditions={"entity_types": ["SECRET_PRIVATE_KEY"]},
        description="Never allow private cryptographic keys to be forwarded to external LLMs.",
    ),
    PolicyRule(
        id="default-redact-secrets",
        name="Redact Cloud & API Secrets",
        priority=30,
        action=PolicyAction.REDACT,
        conditions={"categories": ["secret"]},
        description="Automatically replaces detected API keys, tokens, and JWTs with placeholders.",
    ),
    PolicyRule(
        id="default-redact-pii",
        name="Redact Sensitive PII",
        priority=40,
        action=PolicyAction.REDACT,
        conditions={"categories": ["pii"]},
        description="Replaces credit cards, SSNs, PANs, emails, and phones before forwarding.",
    ),
    PolicyRule(
        id="default-warn-medium-risk",
        name="Warn on Moderate Risk",
        priority=90,
        action=PolicyAction.WARN_AND_LOG,
        conditions={"min_risk_score": 25},
        description="Logs a warning for moderately risky prompts without blocking the caller.",
    ),
]


def _matches_pattern_list(value: str | None, patterns: list[str] | None) -> bool:
    if not patterns:
        return True
    if not value:
        return False
    return any(fnmatch.fnmatch(value.lower(), pat.lower()) for pat in patterns)


def rule_matches(
    rule: PolicyRule,
    inspection: InspectionResult,
    *,
    model: str | None = None,
    environment: str | None = None,
    team_id: str | None = None,
) -> bool:
    """Return True if all specified conditions in `rule` match the inspection context."""
    if not rule.enabled:
        return False

    # Team-scoped rules apply only to their team
    if rule.team_id is not None and rule.team_id != team_id:
        return False

    cond = rule.conditions or {}

    min_risk = cond.get("min_risk_score")
    if min_risk is not None and inspection.risk_score < int(min_risk):
        return False

    max_risk = cond.get("max_risk_score")
    if max_risk is not None and inspection.risk_score > int(max_risk):
        return False

    req_entities = cond.get("entity_types")
    if req_entities:
        req_set = {str(e).upper() for e in req_entities}
        if not ({e.upper() for e in inspection.entity_types} & req_set):
            return False

    req_categories = cond.get("categories")
    if req_categories:
        cat_set = {str(c).lower() for c in req_categories}
        if not ({c.lower() for c in inspection.categories} & cat_set):
            return False

    if not _matches_pattern_list(model, cond.get("models")):
        return False

    req_envs = cond.get("environments")
    if req_envs:
        if not environment or environment.lower() not in {str(e).lower() for e in req_envs}:
            return False

    return True


def evaluate_policies(
    inspection: InspectionResult,
    rules: list[PolicyRule] | None = None,
    *,
    model: str | None = None,
    environment: str | None = None,
    team_id: str | None = None,
) -> PolicyDecision:
    """Evaluate ordered policies and return the highest-precedence matching decision."""
    active_rules = rules if rules is not None and len(rules) > 0 else DEFAULT_POLICIES
    ordered_rules = sorted(active_rules, key=lambda r: r.priority)

    matched_rules: list[PolicyRule] = [
        rule
        for rule in ordered_rules
        if rule_matches(rule, inspection, model=model, environment=environment, team_id=team_id)
    ]

    if not matched_rules:
        return PolicyDecision(
            action=PolicyAction.ALLOW,
            triggered_policies=[],
            reason="Passed all security policies",
        )

    # Pick the strictest action among matched rules; tie-break by lowest priority number.
    winning = max(
        matched_rules,
        key=lambda r: (_ACTION_PRECEDENCE[r.action], -r.priority),
    )
    return PolicyDecision(
        action=winning.action,
        triggered_policies=[r.name for r in matched_rules],
        reason=(
            f"Matched policy '{winning.name}' (priority {winning.priority})"
            f" → {winning.action.value}"
        ),
    )
