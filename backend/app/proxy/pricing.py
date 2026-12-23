"""Token estimation and per-model cost attribution table."""

from __future__ import annotations

import math

# Prices in USD per 1,000,000 tokens: (prompt_usd_per_1m, completion_usd_per_1m)
MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    "mock-shield-1": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4.1": (2.00, 8.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "claude-3-5-sonnet-20241022": (3.00, 15.00),
    "claude-3-5-haiku-20241022": (0.80, 4.00),
    "gemini-2.0-flash": (0.10, 0.40),
    "gemini-1.5-pro": (1.25, 5.00),
}

DEFAULT_PRICING_PER_1M = (0.50, 1.50)

AVAILABLE_MODELS: list[dict[str, str]] = [
    {"id": "mock-shield-1", "owned_by": "promptshield-mock"},
    {"id": "gpt-4o-mini", "owned_by": "openai"},
    {"id": "gpt-4o", "owned_by": "openai"},
    {"id": "gemini-2.0-flash", "owned_by": "google"},
    {"id": "claude-3-5-sonnet-20241022", "owned_by": "anthropic"},
]


def estimate_tokens(text: str) -> int:
    """Fast heuristic token estimator (~4 chars per token for English text)."""
    if not text:
        return 0
    return max(1, math.ceil(len(text) / 4))


def estimate_messages_tokens(messages: list[dict]) -> int:
    total = 0
    for msg in messages:
        total += 4  # role/framing overhead
        content = msg.get("content", "")
        if isinstance(content, str):
            total += estimate_tokens(content)
    return max(1, total)


def calculate_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    """Calculate estimated USD cost for a request."""
    prompt_rate, completion_rate = MODEL_PRICING_PER_1M.get(
        model.lower(), DEFAULT_PRICING_PER_1M
    )
    cost = (prompt_tokens * prompt_rate + completion_tokens * completion_rate) / 1_000_000
    return round(cost, 8)
