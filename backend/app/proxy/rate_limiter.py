"""Atomic Redis Lua sliding-window rate limiter & budget tracker with in-memory fallback."""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from dataclasses import dataclass
from datetime import UTC, datetime

from app.core.config import get_settings

logger = logging.getLogger("promptshield.ratelimit")

# Atomic sliding-window RPM rate limiter using a Redis sorted set.
# KEYS[1] = rate limit key
# ARGV[1] = current timestamp (ms)
# ARGV[2] = window size (ms)
# ARGV[3] = max requests allowed
# ARGV[4] = unique member id
# Returns: {allowed (0|1), remaining, retry_after_seconds}
SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]

redis.call('ZREMRANGEBYSCORE', key, 0, now - window)
local current = redis.call('ZCARD', key)

if current < limit then
    redis.call('ZADD', key, now, member)
    redis.call('PEXPIRE', key, window)
    return {1, limit - current - 1, 0}
else
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_ms = window
    if oldest and oldest[2] then
        retry_ms = math.max(1000, window - (now - tonumber(oldest[2])))
    end
    return {0, 0, math.ceil(retry_ms / 1000)}
end
"""

# Atomic monthly token & USD budget check and increment.
# KEYS[1] = tokens hash key
# ARGV[1] = estimated tokens to check (0 to just check current state)
# ARGV[2] = max tokens
# ARGV[3] = cost_micro_usd to add (integer micro-dollars, 1 USD = 1_000_000)
# ARGV[4] = max_budget_micro_usd
# ARGV[5] = ttl_seconds
BUDGET_CHECK_AND_ADD_LUA = """
local key = KEYS[1]
local add_tokens = tonumber(ARGV[1])
local max_tokens = tonumber(ARGV[2])
local add_micro_usd = tonumber(ARGV[3])
local max_micro_usd = tonumber(ARGV[4])
local ttl = tonumber(ARGV[5])

local cur_tokens = tonumber(redis.call('HGET', key, 'tokens') or '0')
local cur_micro = tonumber(redis.call('HGET', key, 'micro_usd') or '0')

if (max_tokens > 0 and cur_tokens >= max_tokens) or
   (max_micro_usd > 0 and cur_micro >= max_micro_usd) then
    return {0, cur_tokens, cur_micro}
end

if add_tokens > 0 or add_micro_usd > 0 then
    cur_tokens = redis.call('HINCRBY', key, 'tokens', add_tokens)
    cur_micro = redis.call('HINCRBY', key, 'micro_usd', add_micro_usd)
    redis.call('EXPIRE', key, ttl)
end

return {1, cur_tokens, cur_micro}
"""


@dataclass(frozen=True, slots=True)
class RateLimitResult:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int = 0


@dataclass(frozen=True, slots=True)
class BudgetResult:
    allowed: bool
    used_tokens: int
    limit_tokens: int
    used_usd: float
    limit_usd: float


def _current_month_bucket() -> str:
    return datetime.now(UTC).strftime("%Y-%m")


class InMemoryLimiterBackend:
    """Thread/async-safe local fallback when Redis is disabled or unavailable."""

    def __init__(self) -> None:
        self._lock = asyncio.Lock()
        self._windows: dict[str, deque[float]] = {}
        self._budgets: dict[str, tuple[int, float]] = {}  # key -> (tokens, usd)

    async def check_rpm(self, key: str, limit: int, window_seconds: int = 60) -> RateLimitResult:
        now = time.monotonic()
        cutoff = now - window_seconds
        async with self._lock:
            dq = self._windows.setdefault(key, deque())
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if len(dq) < limit:
                dq.append(now)
                return RateLimitResult(
                    allowed=True,
                    limit=limit,
                    remaining=limit - len(dq),
                    retry_after_seconds=0,
                )
            retry_after = max(1, int(window_seconds - (now - dq[0])) + 1)
            return RateLimitResult(
                allowed=False,
                limit=limit,
                remaining=0,
                retry_after_seconds=retry_after,
            )

    async def check_budget(self, key: str, token_limit: int, usd_limit: float) -> BudgetResult:
        async with self._lock:
            used_tokens, used_usd = self._budgets.get(key, (0, 0.0))
        allowed = not (
            (token_limit > 0 and used_tokens >= token_limit)
            or (usd_limit > 0 and used_usd >= usd_limit)
        )
        return BudgetResult(
            allowed=allowed,
            used_tokens=used_tokens,
            limit_tokens=token_limit,
            used_usd=round(used_usd, 6),
            limit_usd=usd_limit,
        )

    async def record_usage(self, key: str, tokens: int, cost_usd: float) -> None:
        async with self._lock:
            cur_tokens, cur_usd = self._budgets.get(key, (0, 0.0))
            self._budgets[key] = (cur_tokens + tokens, cur_usd + cost_usd)

    async def reset(self) -> None:
        async with self._lock:
            self._windows.clear()
            self._budgets.clear()


class DistributedRateLimiter:
    """Unified rate limiter using Redis Lua scripts when configured, else in-memory fallback."""

    def __init__(self) -> None:
        self._memory = InMemoryLimiterBackend()
        self._redis = None
        self._rpm_sha: str | None = None
        self._budget_sha: str | None = None
        self._seq = 0

    async def _get_redis(self):
        settings = get_settings()
        if not (settings.REDIS_ENABLED and settings.REDIS_URL):
            return None
        if self._redis is None:
            try:
                import redis.asyncio as aioredis

                client = aioredis.from_url(settings.REDIS_URL, decode_responses=True)
                await client.ping()
                self._rpm_sha = await client.script_load(SLIDING_WINDOW_LUA)
                self._budget_sha = await client.script_load(BUDGET_CHECK_AND_ADD_LUA)
                self._redis = client
                logger.info("Connected to Redis for atomic Lua rate limiting")
            except Exception as exc:
                logger.warning(
                    "Redis unavailable; falling back to in-memory rate limiter",
                    extra={"error": str(exc)},
                )
                return None
        return self._redis

    async def check_rpm(
        self, scope_id: str, limit: int, window_seconds: int = 60
    ) -> RateLimitResult:
        key = f"ps:rpm:{scope_id}"
        r = await self._get_redis()
        if r is not None and self._rpm_sha is not None:
            try:
                self._seq += 1
                now_ms = int(time.time() * 1000)
                member = f"{now_ms}-{self._seq}"
                allowed, remaining, retry_after = await r.evalsha(
                    self._rpm_sha, 1, key, now_ms, window_seconds * 1000, limit, member
                )
                return RateLimitResult(
                    allowed=bool(allowed),
                    limit=limit,
                    remaining=int(remaining),
                    retry_after_seconds=int(retry_after),
                )
            except Exception as exc:
                logger.warning("Redis RPM eval failed; using memory", extra={"error": str(exc)})
        return await self._memory.check_rpm(key, limit, window_seconds)

    async def check_budget(
        self, scope_id: str, token_limit: int, usd_limit: float
    ) -> BudgetResult:
        key = f"ps:budget:{scope_id}:{_current_month_bucket()}"
        r = await self._get_redis()
        if r is not None and self._budget_sha is not None:
            try:
                max_micro = int(round(usd_limit * 1_000_000))
                allowed, cur_tokens, cur_micro = await r.evalsha(
                    self._budget_sha, 1, key, 0, token_limit, 0, max_micro, 35 * 86400
                )
                return BudgetResult(
                    allowed=bool(allowed),
                    used_tokens=int(cur_tokens),
                    limit_tokens=token_limit,
                    used_usd=round(int(cur_micro) / 1_000_000, 6),
                    limit_usd=usd_limit,
                )
            except Exception as exc:
                logger.warning("Redis budget check failed; using memory", extra={"error": str(exc)})
        return await self._memory.check_budget(key, token_limit, usd_limit)

    async def record_usage(self, scope_id: str, tokens: int, cost_usd: float) -> None:
        key = f"ps:budget:{scope_id}:{_current_month_bucket()}"
        r = await self._get_redis()
        if r is not None and self._budget_sha is not None:
            try:
                add_micro = int(round(cost_usd * 1_000_000))
                await r.evalsha(
                    self._budget_sha, 1, key, tokens, 0, add_micro, 0, 35 * 86400
                )
                return
            except Exception as exc:
                logger.warning(
                    "Redis budget increment failed; using memory", extra={"error": str(exc)}
                )
        await self._memory.record_usage(key, tokens, cost_usd)

    async def reset_memory(self) -> None:
        await self._memory.reset()


_rate_limiter = DistributedRateLimiter()


def get_rate_limiter() -> DistributedRateLimiter:
    return _rate_limiter
