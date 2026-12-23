"""Multi-provider routing with automatic failover on 429/5xx/timeouts."""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any

from app.core.config import get_settings
from app.proxy.providers import (
    AnthropicProvider,
    BaseLLMProvider,
    GeminiProvider,
    MockLLMProvider,
    OpenAIProvider,
    ProviderError,
)

logger = logging.getLogger("promptshield.router")


@dataclass(frozen=True, slots=True)
class RouteResult:
    response: dict[str, Any]
    provider_used: str
    failover_triggered: bool


class ProviderRouter:
    """Registry and automatic failover router across LLM providers."""

    def __init__(self) -> None:
        self._providers: dict[str, BaseLLMProvider] = {
            "mock": MockLLMProvider(),
            "openai": OpenAIProvider(),
            "gemini": GeminiProvider(),
            "anthropic": AnthropicProvider(),
        }

    def register(self, name: str, provider: BaseLLMProvider) -> None:
        self._providers[name] = provider

    def get(self, name: str) -> BaseLLMProvider:
        if name not in self._providers:
            return self._providers["mock"]
        return self._providers[name]

    def _resolve_chain(
        self, primary: str | None = None, fallback: str | None = None
    ) -> list[str]:
        settings = get_settings()
        p = primary or settings.DEFAULT_LLM_PROVIDER
        f = fallback or settings.FALLBACK_LLM_PROVIDER
        chain = [p]
        if f and f != p:
            chain.append(f)
        return chain

    async def chat_completion(
        self,
        payload: dict[str, Any],
        *,
        primary: str | None = None,
        fallback: str | None = None,
    ) -> RouteResult:
        chain = self._resolve_chain(primary, fallback)
        last_error: ProviderError | None = None

        for idx, provider_name in enumerate(chain):
            provider = self.get(provider_name)
            try:
                result = await provider.chat_completion(payload)
                return RouteResult(
                    response=result,
                    provider_used=provider.name,
                    failover_triggered=idx > 0,
                )
            except ProviderError as exc:
                last_error = exc
                if not exc.retryable or idx == len(chain) - 1:
                    raise
                logger.warning(
                    "Primary provider failed; failing over",
                    extra={
                        "failed_provider": provider_name,
                        "status_code": exc.status_code,
                        "next_provider": chain[idx + 1],
                    },
                )

        raise last_error or ProviderError("No LLM provider available", status_code=503)

    async def stream_chat_completion(
        self,
        payload: dict[str, Any],
        *,
        primary: str | None = None,
        fallback: str | None = None,
    ) -> tuple[AsyncIterator[str], str, bool]:
        """Connect to primary stream, automatically failing over before first byte."""
        chain = self._resolve_chain(primary, fallback)
        last_error: ProviderError | None = None

        for idx, provider_name in enumerate(chain):
            provider = self.get(provider_name)
            gen = provider.stream_chat_completion(payload)
            try:
                first_chunk = await anext(gen)
            except StopAsyncIteration:
                async def _empty() -> AsyncIterator[str]:
                    yield "data: [DONE]\n\n"

                return _empty(), provider.name, idx > 0
            except ProviderError as exc:
                last_error = exc
                if not exc.retryable or idx == len(chain) - 1:
                    raise
                logger.warning(
                    "Primary streaming provider failed; failing over",
                    extra={
                        "failed_provider": provider_name,
                        "status_code": exc.status_code,
                        "next_provider": chain[idx + 1],
                    },
                )
                continue

            async def _chained(first: str, rest: AsyncIterator[str]) -> AsyncIterator[str]:
                yield first
                async for item in rest:
                    yield item

            return _chained(first_chunk, gen), provider.name, idx > 0

        raise last_error or ProviderError("No streaming provider available", status_code=503)


_router = ProviderRouter()


def get_provider_router() -> ProviderRouter:
    return _router
