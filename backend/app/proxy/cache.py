"""Normalized response cache (Redis when enabled, automatic in-memory fallback).

Only caches *sanitized* (redacted) non-streaming prompts keyed by
SHA-256(org_id + model + temperature + normalized messages).
Never caches raw secrets or errors.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import time
from typing import Any

from app.core.config import get_settings

logger = logging.getLogger("promptshield.cache")


def build_cache_key(
    *,
    org_id: str,
    model: str,
    messages: list[dict[str, Any]],
    temperature: float | None = None,
) -> str:
    """Create a deterministic SHA-256 cache key scoped to the organization."""
    normalized_msgs = [
        {
            "role": str(m.get("role", "")).strip().lower(),
            "content": " ".join(str(m.get("content", "")).split())
            if isinstance(m.get("content"), str)
            else m.get("content"),
        }
        for m in messages
    ]
    payload = {
        "org_id": org_id,
        "model": model.lower(),
        "temperature": temperature if temperature is not None else "default",
        "messages": normalized_msgs,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    return f"ps:cache:{digest}"


class ResponseCache:
    """Two-tier cache supporting Redis with seamless in-memory TTL fallback."""

    def __init__(self, max_memory_entries: int = 512) -> None:
        self._max_memory_entries = max_memory_entries
        self._lock = asyncio.Lock()
        self._memory: dict[str, tuple[float, str]] = {}
        self._redis = None
        self.hits = 0
        self.misses = 0

    async def _get_redis(self):
        settings = get_settings()
        if not (settings.REDIS_ENABLED and settings.REDIS_URL):
            return None
        if self._redis is None:
            try:
                import redis.asyncio as aioredis

                client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
                await client.ping()
                self._redis = client
            except Exception as exc:
                logger.warning(
                    "Redis cache unavailable; using in-memory fallback",
                    extra={"error": str(exc)},
                )
                return None
        return self._redis

    async def get(self, key: str) -> dict[str, Any] | None:
        settings = get_settings()
        if not settings.CACHE_ENABLED:
            return None

        r = await self._get_redis()
        if r is not None:
            try:
                cached = await r.get(key)
                if cached:
                    self.hits += 1
                    return json.loads(cached)
                self.misses += 1
                return None
            except Exception as exc:
                logger.warning("Redis cache get failed", extra={"error": str(exc)})

        now = time.monotonic()
        async with self._lock:
            entry = self._memory.get(key)
            if entry is None:
                self.misses += 1
                return None
            expires_at, serialized = entry
            if expires_at <= now:
                self._memory.pop(key, None)
                self.misses += 1
                return None
            self.hits += 1
            return json.loads(serialized)

    async def set(
        self,
        key: str,
        value: dict[str, Any],
        ttl_seconds: int | None = None,
    ) -> None:
        settings = get_settings()
        if not settings.CACHE_ENABLED:
            return
        ttl = ttl_seconds or settings.CACHE_TTL_SECONDS
        serialized = json.dumps(value)

        r = await self._get_redis()
        if r is not None:
            try:
                await r.setex(key, ttl, serialized)
                return
            except Exception as exc:
                logger.warning("Redis cache set failed", extra={"error": str(exc)})

        expires_at = time.monotonic() + ttl
        async with self._lock:
            if len(self._memory) >= self._max_memory_entries:
                # Evict oldest expiring entry to bound memory usage
                oldest_key = min(self._memory, key=lambda k: self._memory[k][0])
                self._memory.pop(oldest_key, None)
            self._memory[key] = (expires_at, serialized)

    async def clear(self) -> None:
        async with self._lock:
            self._memory.clear()
            self.hits = 0
            self.misses = 0


_response_cache = ResponseCache()


def get_response_cache() -> ResponseCache:
    return _response_cache
