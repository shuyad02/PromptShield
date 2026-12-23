"""Regex + Shannon entropy secret scanner."""

from __future__ import annotations

import math
import re
from collections import Counter

from app.detection.types import EntityCategory, Finding, Severity

_SECRET_PATTERNS: list[tuple[str, Severity, re.Pattern[str], str]] = [
    (
        "SECRET_PRIVATE_KEY",
        Severity.CRITICAL,
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        "PEM-encoded private cryptographic key",
    ),
    (
        "SECRET_AWS_KEY",
        Severity.CRITICAL,
        re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),
        "AWS IAM access key identifier",
    ),
    (
        "SECRET_AWS_SECRET",
        Severity.CRITICAL,
        re.compile(
            r"(?i)(?:aws_secret_access_key|aws_secret)\s*[:=]\s*['\"]?([A-Za-z0-9/+=]{40})['\"]?"
        ),
        "AWS secret access key",
    ),
    (
        "SECRET_GITHUB_TOKEN",
        Severity.CRITICAL,
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b"),
        "GitHub personal or app access token",
    ),
    (
        "SECRET_OPENAI_KEY",
        Severity.CRITICAL,
        re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
        "OpenAI API key",
    ),
    (
        "SECRET_ANTHROPIC_KEY",
        Severity.CRITICAL,
        re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b"),
        "Anthropic API key",
    ),
    (
        "SECRET_GCP_KEY",
        Severity.HIGH,
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "Google Cloud / Gemini API key",
    ),
    (
        "SECRET_JWT",
        Severity.HIGH,
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "JSON Web Token (JWT)",
    ),
    (
        "SECRET_SLACK_TOKEN",
        Severity.HIGH,
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "Slack API token",
    ),
]

# Contextual assignment detector for high-entropy generic secrets
_GENERIC_ASSIGNMENT_RE = re.compile(
    r"(?i)\b(?:secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|password|passwd|bearer)"
    r"\s*[:=]\s*['\"]?([A-Za-z0-9+/=_\-]{20,})['\"]?"
)
_STANDALONE_HIGH_ENTROPY_RE = re.compile(r"\b[A-Za-z0-9+/=_\-]{32,}\b")
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def shannon_entropy(data: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not data:
        return 0.0
    counts = Counter(data)
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def _is_likely_secret_string(token: str, min_entropy: float = 4.2) -> bool:
    if _UUID_RE.match(token):
        return False
    # Exclude pure hex hashes shorter than 40 chars or repetitive strings
    if len(set(token)) < 10:
        return False
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    has_digit = any(c.isdigit() for c in token)
    if sum((has_upper, has_lower, has_digit)) < 2:
        return False
    return shannon_entropy(token) >= min_entropy


def scan_secrets(text: str) -> list[Finding]:
    """Scan text for known secret patterns and high-entropy credentials."""
    findings: list[Finding] = []
    matched_ranges: list[tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(start < m_end and end > m_start for m_start, m_end in matched_ranges)

    for entity_type, severity, pattern, description in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            # If pattern has a capturing group (e.g. AWS secret value), redact the secret value.
            if match.lastindex and match.lastindex >= 1:
                start, end = match.span(1)
                value = match.group(1)
            else:
                start, end = match.span()
                value = match.group(0)
            if _overlaps(start, end):
                continue
            findings.append(
                Finding(
                    entity_type=entity_type,
                    category=EntityCategory.SECRET,
                    severity=severity,
                    start=start,
                    end=end,
                    value=value,
                    confidence=0.98,
                    description=description,
                )
            )
            matched_ranges.append((start, end))

    # Contextual high-entropy assignments (api_key=..., client_secret=...)
    for match in _GENERIC_ASSIGNMENT_RE.finditer(text):
        start, end = match.span(1)
        value = match.group(1)
        if _overlaps(start, end):
            continue
        entropy = shannon_entropy(value)
        if entropy >= 3.6:
            findings.append(
                Finding(
                    entity_type="SECRET_HIGH_ENTROPY",
                    category=EntityCategory.SECRET,
                    severity=Severity.HIGH,
                    start=start,
                    end=end,
                    value=value,
                    confidence=min(0.95, round(entropy / 5.0, 2)),
                    description=f"High-entropy credential assignment (entropy={entropy:.2f})",
                )
            )
            matched_ranges.append((start, end))

    # Standalone high-entropy tokens (long random API keys/secrets without known prefix)
    for match in _STANDALONE_HIGH_ENTROPY_RE.finditer(text):
        start, end = match.span()
        value = match.group(0)
        if _overlaps(start, end):
            continue
        # Skip URL path segments preceded by '/'
        if start > 0 and text[start - 1] in {"/", ":"}:
            continue
        if _is_likely_secret_string(value, min_entropy=4.35):
            entropy = shannon_entropy(value)
            findings.append(
                Finding(
                    entity_type="SECRET_HIGH_ENTROPY",
                    category=EntityCategory.SECRET,
                    severity=Severity.MEDIUM,
                    start=start,
                    end=end,
                    value=value,
                    confidence=min(0.9, round(entropy / 5.5, 2)),
                    description=f"High-entropy secret-like token (entropy={entropy:.2f})",
                )
            )
            matched_ranges.append((start, end))

    return findings
