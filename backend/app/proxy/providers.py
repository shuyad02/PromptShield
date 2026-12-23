"""LLM provider adapters: built-in Mock LLM, OpenAI, Gemini, and Anthropic."""

from __future__ import annotations

import asyncio
import json
import time
import uuid
from abc import ABC, abstractmethod
from collections.abc import AsyncIterator
from typing import Any

import httpx

from app.core.config import get_settings
from app.proxy.pricing import estimate_messages_tokens, estimate_tokens


class ProviderError(Exception):
    """Normalized upstream provider error carrying retryability metadata."""

    def __init__(self, message: str, *, status_code: int = 502, retryable: bool = True) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.retryable = retryable


class BaseLLMProvider(ABC):
    name: str

    @abstractmethod
    async def chat_completion(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Execute a non-streaming OpenAI-compatible chat completion."""

    @abstractmethod
    async def stream_chat_completion(self, payload: dict[str, Any]) -> AsyncIterator[str]:
        """Yield OpenAI-compatible SSE lines (`data: {...}\\n\\n`), ending in `[DONE]`."""


def _build_mock_reply(messages: list[dict[str, Any]], model: str) -> str:
    last_user = ""
    for msg in reversed(messages):
        if msg.get("role") == "user" and isinstance(msg.get("content"), str):
            last_user = msg["content"]
            break

    snippet = last_user.strip()[:280]
    placeholders = ("<SECRET_", "<EMAIL_", "<CREDIT_CARD_", "<SSN_")
    if any(p in snippet for p in placeholders):
        return (
            f"[PromptShield Mock:{model}] I received your sanitized request safely. "
            f"Summary of redacted input: {snippet}. "
            "No raw credentials or PII were transmitted to the model."
        )
    return (
        f"[PromptShield Mock:{model}] Request inspected and approved. "
        f"Here is a simulated response to: \"{snippet}\""
    )


class MockLLMProvider(BaseLLMProvider):
    """Zero-cost built-in LLM provider for local dev, demos, and deterministic testing."""

    name = "mock"

    def __init__(self) -> None:
        self.last_received_messages: list[dict[str, Any]] = []

    async def chat_completion(self, payload: dict[str, Any]) -> dict[str, Any]:
        messages = payload.get("messages", [])
        self.last_received_messages = messages
        model = payload.get("model", "mock-shield-1")
        reply = _build_mock_reply(messages, model)
        prompt_tokens = estimate_messages_tokens(messages)
        completion_tokens = estimate_tokens(reply)
        return {
            "id": f"chatcmpl-mock-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": reply},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
            },
        }

    async def stream_chat_completion(self, payload: dict[str, Any]) -> AsyncIterator[str]:
        messages = payload.get("messages", [])
        self.last_received_messages = messages
        model = payload.get("model", "mock-shield-1")
        reply = _build_mock_reply(messages, model)
        chunk_id = f"chatcmpl-mock-{uuid.uuid4().hex[:12]}"
        created = int(time.time())

        # Stream in word-sized chunks to mimic real LLM SSE streaming
        words = reply.split(" ")
        for idx, word in enumerate(words):
            token = word if idx == 0 else f" {word}"
            data = {
                "id": chunk_id,
                "object": "chat.completion.chunk",
                "created": created,
                "model": model,
                "choices": [
                    {
                        "index": 0,
                        "delta": {"content": token},
                        "finish_reason": None,
                    }
                ],
            }
            yield f"data: {json.dumps(data)}\n\n"
            await asyncio.sleep(0)

        final_chunk = {
            "id": chunk_id,
            "object": "chat.completion.chunk",
            "created": created,
            "model": model,
            "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
        }
        yield f"data: {json.dumps(final_chunk)}\n\n"
        yield "data: [DONE]\n\n"


class OpenAIProvider(BaseLLMProvider):
    """Async httpx streaming proxy for OpenAI and OpenAI-compatible APIs."""

    name = "openai"

    async def chat_completion(self, payload: dict[str, Any]) -> dict[str, Any]:
        settings = get_settings()
        if not settings.OPENAI_API_KEY:
            raise ProviderError("OPENAI_API_KEY is not configured", status_code=503, retryable=True)
        url = f"{settings.OPENAI_BASE_URL.rstrip('/')}/chat/completions"
        headers = {
            "Authorization": f"Bearer {settings.OPENAI_API_KEY}",
            "Content-Type": "application/json",
        }
        body = {**payload, "stream": False}
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, headers=headers, json=body)
        except httpx.HTTPError as exc:
            raise ProviderError(f"OpenAI connection failed: {exc}", status_code=502) from exc

        if resp.status_code == 429 or resp.status_code >= 500:
            raise ProviderError(
                f"OpenAI upstream returned {resp.status_code}",
                status_code=resp.status_code,
                retryable=True,
            )
        if resp.status_code >= 400:
            raise ProviderError(
                f"OpenAI rejected request ({resp.status_code})",
                status_code=resp.status_code,
                retryable=False,
            )
        return resp.json()

    async def stream_chat_completion(self, payload: dict[str, Any]) -> AsyncIterator[str]:
        settings = get_settings()
        if not settings.OPENAI_API_KEY:
            raise ProviderError("OPENAI_API_KEY is not configured", status_code=503, retryable=True)
        url = f"{settings.OPENAI_BASE_URL.rstrip('/')}/chat/completions"
        headers = {
            "Authorization": f"Bearer {settings.OPENAI_API_KEY}",
            "Content-Type": "application/json",
        }
        body = {**payload, "stream": True}
        try:
            async with httpx.AsyncClient(timeout=60.0) as client:
                async with client.stream("POST", url, headers=headers, json=body) as resp:
                    if resp.status_code == 429 or resp.status_code >= 500:
                        raise ProviderError(
                            f"OpenAI upstream stream returned {resp.status_code}",
                            status_code=resp.status_code,
                            retryable=True,
                        )
                    if resp.status_code >= 400:
                        raise ProviderError(
                            f"OpenAI rejected stream ({resp.status_code})",
                            status_code=resp.status_code,
                            retryable=False,
                        )
                    async for line in resp.aiter_lines():
                        if line.startswith("data:"):
                            yield f"{line}\n\n"
        except httpx.HTTPError as exc:
            raise ProviderError(f"OpenAI stream error: {exc}", status_code=502) from exc


class GeminiProvider(BaseLLMProvider):
    """Google Gemini adapter normalized to OpenAI chat completion format."""

    name = "gemini"

    async def chat_completion(self, payload: dict[str, Any]) -> dict[str, Any]:
        settings = get_settings()
        if not settings.GEMINI_API_KEY:
            raise ProviderError("GEMINI_API_KEY is not configured", status_code=503, retryable=True)
        model = payload.get("model", "gemini-2.0-flash")
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{model}:generateContent?key={settings.GEMINI_API_KEY}"
        )
        contents = [
            {
                "role": "model" if m.get("role") == "assistant" else "user",
                "parts": [{"text": str(m.get("content", ""))}],
            }
            for m in payload.get("messages", [])
        ]
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(url, json={"contents": contents})
        except httpx.HTTPError as exc:
            raise ProviderError(f"Gemini connection failed: {exc}", status_code=502) from exc

        if resp.status_code == 429 or resp.status_code >= 500:
            raise ProviderError(
                f"Gemini upstream returned {resp.status_code}",
                status_code=resp.status_code,
                retryable=True,
            )
        if resp.status_code >= 400:
            raise ProviderError(
                f"Gemini rejected request ({resp.status_code})",
                status_code=resp.status_code,
                retryable=False,
            )
        data = resp.json()
        text = ""
        candidates = data.get("candidates") or []
        if candidates:
            parts = candidates[0].get("content", {}).get("parts") or []
            text = "".join(p.get("text", "") for p in parts)
        prompt_tokens = estimate_messages_tokens(payload.get("messages", []))
        completion_tokens = estimate_tokens(text)
        return {
            "id": f"chatcmpl-gem-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
            },
        }

    async def stream_chat_completion(self, payload: dict[str, Any]) -> AsyncIterator[str]:
        result = await self.chat_completion(payload)
        text = result["choices"][0]["message"]["content"]
        chunk = {
            "id": result["id"],
            "object": "chat.completion.chunk",
            "created": result["created"],
            "model": result["model"],
            "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": "stop"}],
        }
        yield f"data: {json.dumps(chunk)}\n\n"
        yield "data: [DONE]\n\n"


class AnthropicProvider(BaseLLMProvider):
    """Anthropic Messages API adapter normalized to OpenAI chat completion format."""

    name = "anthropic"

    async def chat_completion(self, payload: dict[str, Any]) -> dict[str, Any]:
        settings = get_settings()
        if not settings.ANTHROPIC_API_KEY:
            raise ProviderError(
                "ANTHROPIC_API_KEY is not configured", status_code=503, retryable=True
            )
        model = payload.get("model", "claude-3-5-sonnet-20241022")
        system_parts = [
            str(m.get("content", ""))
            for m in payload.get("messages", [])
            if m.get("role") == "system"
        ]
        chat_messages = [
            {"role": m.get("role", "user"), "content": str(m.get("content", ""))}
            for m in payload.get("messages", [])
            if m.get("role") in {"user", "assistant"}
        ]
        body: dict[str, Any] = {
            "model": model,
            "max_tokens": payload.get("max_tokens", 1024),
            "messages": chat_messages or [{"role": "user", "content": ""}],
        }
        if system_parts:
            body["system"] = "\n".join(system_parts)

        headers = {
            "x-api-key": settings.ANTHROPIC_API_KEY,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                resp = await client.post(
                    "https://api.anthropic.com/v1/messages", headers=headers, json=body
                )
        except httpx.HTTPError as exc:
            raise ProviderError(f"Anthropic connection failed: {exc}", status_code=502) from exc

        if resp.status_code == 429 or resp.status_code >= 500:
            raise ProviderError(
                f"Anthropic upstream returned {resp.status_code}",
                status_code=resp.status_code,
                retryable=True,
            )
        if resp.status_code >= 400:
            raise ProviderError(
                f"Anthropic rejected request ({resp.status_code})",
                status_code=resp.status_code,
                retryable=False,
            )
        data = resp.json()
        blocks = data.get("content") or []
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        usage = data.get("usage") or {}
        prompt_tokens = int(usage.get("input_tokens") or estimate_messages_tokens(chat_messages))
        completion_tokens = int(usage.get("output_tokens") or estimate_tokens(text))
        return {
            "id": f"chatcmpl-ant-{uuid.uuid4().hex[:12]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": text},
                    "finish_reason": "stop",
                }
            ],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
                "total_tokens": prompt_tokens + completion_tokens,
            },
        }

    async def stream_chat_completion(self, payload: dict[str, Any]) -> AsyncIterator[str]:
        result = await self.chat_completion(payload)
        text = result["choices"][0]["message"]["content"]
        chunk = {
            "id": result["id"],
            "object": "chat.completion.chunk",
            "created": result["created"],
            "model": result["model"],
            "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": "stop"}],
        }
        yield f"data: {json.dumps(chunk)}\n\n"
        yield "data: [DONE]\n\n"
