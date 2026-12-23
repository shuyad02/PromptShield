"""Cryptographic helpers: Argon2id passwords, JWT access tokens, opaque refresh & API keys."""

from __future__ import annotations

import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from app.core.config import get_settings

VIRTUAL_KEY_PREFIX = "ps_live_"
_password_hasher = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2)


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    try:
        return _password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def sha256_hex(value: str) -> str:
    """Compute a lowercase SHA-256 hex digest."""
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def constant_time_equals(a: str, b: str) -> bool:
    """Compare two strings using constant-time equality."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def create_access_token(
    subject: str,
    role: str,
    org_id: str,
    email: str,
    expires_minutes: int | None = None,
) -> tuple[str, int]:
    """Create a short-lived signed JWT access token.

    Returns (encoded_jwt, expires_in_seconds).
    """
    settings = get_settings()
    ttl_minutes = expires_minutes or settings.ACCESS_TOKEN_EXPIRE_MINUTES
    now = datetime.now(UTC)
    exp = now + timedelta(minutes=ttl_minutes)
    payload: dict[str, Any] = {
        "sub": subject,
        "role": role,
        "org_id": org_id,
        "email": email,
        "type": "access",
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
        "jti": secrets.token_hex(12),
    }
    token = jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)
    return token, ttl_minutes * 60


def decode_access_token(token: str) -> dict[str, Any]:
    """Decode and validate a JWT access token. Raises jwt.PyJWTError on failure."""
    settings = get_settings()
    payload = jwt.decode(
        token,
        settings.JWT_SECRET_KEY,
        algorithms=[settings.JWT_ALGORITHM],
        options={"require": ["sub", "exp", "iat", "type"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Invalid token type")
    return payload


def generate_refresh_token() -> tuple[str, str]:
    """Generate an opaque refresh token and its SHA-256 hash.

    Returns (raw_token, token_hash). Only store token_hash in the database.
    """
    raw = secrets.token_urlsafe(48)
    return raw, sha256_hex(raw)


def generate_virtual_api_key(prefix: str = VIRTUAL_KEY_PREFIX) -> tuple[str, str, str]:
    """Generate a virtual PromptShield API key (`ps_live_...`).

    Returns (raw_key, key_prefix, key_hash).
    Only `key_prefix` (for display) and `key_hash` (SHA-256) are persisted.
    """
    secret_part = secrets.token_urlsafe(32)
    raw_key = f"{prefix}{secret_part}"
    display_prefix = raw_key[:16]
    return raw_key, display_prefix, sha256_hex(raw_key)
