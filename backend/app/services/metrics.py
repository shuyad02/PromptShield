"""Prometheus metrics registry for PromptShield gateway observability."""

from __future__ import annotations

from prometheus_client import Counter, Histogram

REQUESTS_TOTAL = Counter(
    "promptshield_requests_total",
    "Total LLM proxy requests inspected by PromptShield",
    ["action", "provider", "model", "status_code"],
)

THREATS_BLOCKED_TOTAL = Counter(
    "promptshield_threats_blocked_total",
    "Total prompt injection or policy violations blocked",
)

ENTITIES_REDACTED_TOTAL = Counter(
    "promptshield_entities_redacted_total",
    "Total sensitive entities redacted before forwarding to LLM providers",
    ["category"],
)

TOKENS_TOTAL = Counter(
    "promptshield_tokens_total",
    "Total tokens proxied through PromptShield",
    ["model", "provider"],
)

COST_USD_TOTAL = Counter(
    "promptshield_cost_usd_total",
    "Estimated LLM spend in USD tracked by PromptShield",
    ["model"],
)

REQUEST_LATENCY_MS = Histogram(
    "promptshield_request_latency_ms",
    "End-to-end gateway inspection + proxy latency in milliseconds",
    buckets=(5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000),
)


def record_proxy_metrics(
    *,
    action: str,
    provider: str,
    model: str,
    status_code: int,
    latency_ms: float,
    total_tokens: int = 0,
    cost_usd: float = 0.0,
    secret_count: int = 0,
    pii_count: int = 0,
) -> None:
    """Update Prometheus metrics after a gateway request finishes."""
    REQUESTS_TOTAL.labels(
        action=action,
        provider=provider,
        model=model,
        status_code=str(status_code),
    ).inc()
    REQUEST_LATENCY_MS.observe(latency_ms)

    if action == "BLOCK":
        THREATS_BLOCKED_TOTAL.inc()
    if secret_count > 0:
        ENTITIES_REDACTED_TOTAL.labels(category="secret").inc(secret_count)
    if pii_count > 0:
        ENTITIES_REDACTED_TOTAL.labels(category="pii").inc(pii_count)
    if total_tokens > 0:
        TOKENS_TOTAL.labels(model=model, provider=provider).inc(total_tokens)
    if cost_usd > 0:
        COST_USD_TOTAL.labels(model=model).inc(cost_usd)
