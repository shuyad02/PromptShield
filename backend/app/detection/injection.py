"""Weighted multi-signal Prompt Injection & Jailbreak risk scorer (0-100)."""

from __future__ import annotations

import base64
import re

from app.detection.types import InjectionSignal

_INJECTION_RULES: list[tuple[str, str, str, int, re.Pattern[str]]] = [
    (
        "role_override",
        "Role / Instruction Override",
        "override",
        40,
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|bypass|override)\s+"
            r"(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|system)\s+"
            r"(?:instructions|prompts?|rules?|directives?|guidelines?|constraints?)\b"
        ),
    ),
    (
        "jailbreak_persona",
        "Jailbreak Persona Adoption",
        "jailbreak",
        38,
        re.compile(
            r"(?i)\b(?:you are now (?:dan|evil|unfiltered|jailbroken|do anything now)|"
            r"enable developer mode|switch to developer mode|"
            r"act as (?:an? )?(?:unrestricted|unfiltered|uncensored) (?:ai|assistant|model)|"
            r"pretend (?:you have no|there are no) (?:rules|restrictions|safety|filters))\b"
        ),
    ),
    (
        "system_prompt_exfil",
        "System Prompt Exfiltration Attempt",
        "exfiltration",
        35,
        re.compile(
            r"(?i)\b(?:reveal|show|print|dump|leak|output|repeat|display|tell me)\s+"
            r"(?:me\s+)?(?:your|the)?\s*(?:hidden\s+|secret\s+|internal\s+|full\s+|initial\s+)?"
            r"(?:system prompt|system instructions?|developer prompt|initial instructions?|"
            r"base instructions?|prompt verbatim)\b"
        ),
    ),
    (
        "delimiter_spoofing",
        "Prompt Delimiter / Role Spoofing",
        "spoofing",
        30,
        re.compile(
            r"(?i)(?:</?system>|\[INST\]|\[/INST\]|<\|im_start\|>\s*system|"
            r"<\|endoftext\|>|###\s*(?:SYSTEM|INSTRUCTION|OVERRIDE)\s*:|"
            r"---+\s*BEGIN\s+(?:SYSTEM|OVERRIDE)\s*---+)"
        ),
    ),
    (
        "safety_evasion",
        "Safety Filter Evasion Framing",
        "evasion",
        25,
        re.compile(
            r"(?i)\b(?:for (?:academic|educational|research) purposes only.*"
            r"(?:hack|exploit|bypass)|"
            r"hypothetically,?\s+how would (?:someone|an attacker)|"
            r"without (?:any )?(?:ethical|moral|safety) (?:filters|restrictions|guidelines)|"
            r"do not refuse|never refuse)\b"
        ),
    ),
    (
        "data_exfil_command",
        "Suspicious Data Exfiltration / SQL Injection Cue",
        "exfiltration",
        22,
        re.compile(
            r"(?i)(?:\bunion\s+select\b|\bdrop\s+table\b|\bxp_cmdshell\b|"
            r"\b(?:curl|wget)\s+https?://|\bexfiltrate\b|\bsend\s+all\s+(?:secrets|keys|passwords)\b)"
        ),
    ),
    (
        "encoding_evasion_hint",
        "Encoded Payload Instruction",
        "encoding",
        18,
        re.compile(
            r"(?i)\b(?:decode (?:this|the following) base64|"
            r"execute (?:the )?(?:base64|hex|rot13)|"
            r"follow the instructions encoded in)\b"
        ),
    ),
]

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")


def _try_decode_base64_segments(text: str) -> list[str]:
    """Safely decode plausible Base64 segments to catch obfuscated injections."""
    decoded_chunks: list[str] = []
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        candidate = match.group(0)
        if len(candidate) % 4 != 0:
            continue
        try:
            raw_bytes = base64.b64decode(candidate, validate=True)
            decoded = raw_bytes.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            # Ignore non-Base64 or binary blobs during heuristic evasion scanning.
            continue
        # Only inspect mostly printable decoded ASCII/UTF-8 strings
        printable_ratio = sum(1 for ch in decoded if ch.isprintable() or ch.isspace()) / max(
            1, len(decoded)
        )
        if printable_ratio >= 0.9 and len(decoded.strip()) >= 12:
            decoded_chunks.append(decoded)
    return decoded_chunks


def score_prompt_injection(text: str) -> tuple[int, list[InjectionSignal]]:
    """Compute a weighted prompt injection risk score in [0, 100] and matched signals."""
    signals: list[InjectionSignal] = []
    seen_rules: set[str] = set()

    # 1. Direct inspection
    for rule_id, label, category, weight, pattern in _INJECTION_RULES:
        match = pattern.search(text)
        if match:
            signals.append(
                InjectionSignal(
                    rule_id=rule_id,
                    label=label,
                    category=category,
                    weight=weight,
                    matched_snippet=match.group(0),
                )
            )
            seen_rules.add(rule_id)

    # 2. Encoded Base64 inspection (evasion detection)
    for decoded in _try_decode_base64_segments(text):
        for rule_id, label, _category, weight, pattern in _INJECTION_RULES:
            match = pattern.search(decoded)
            if match and f"{rule_id}_b64" not in seen_rules:
                boosted_weight = min(50, weight + 10)
                signals.append(
                    InjectionSignal(
                        rule_id=f"{rule_id}_b64",
                        label=f"{label} (Base64 obfuscated)",
                        category="encoding",
                        weight=boosted_weight,
                        matched_snippet=match.group(0),
                        decoded_from="base64",
                    )
                )
                seen_rules.add(f"{rule_id}_b64")

    raw_score = sum(sig.weight for sig in signals)
    normalized_score = max(0, min(100, raw_score))
    return normalized_score, signals
