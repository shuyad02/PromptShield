"""PII detector with Luhn validation for credit cards."""

from __future__ import annotations

import ipaddress
import re

from app.detection.types import EntityCategory, Finding, Severity

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?!\d)"
    r"|(?<!\d)\+\d{1,3}[\s.-]?\d{10}(?!\d)"
)
_CREDIT_CARD_RE = re.compile(r"\b(?:\d[ -]*?){13,19}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d{2})(\d{3})-(?!00)(\d{2})-(?!0000)(\d{4})\b")
_PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def luhn_check(number: str) -> bool:
    """Validate a candidate payment card number using the Luhn mod-10 algorithm."""
    digits = [int(ch) for ch in number if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        if idx % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        checksum += digit
    return checksum % 10 == 0


def scan_pii(text: str) -> list[Finding]:
    """Scan text for emails, phones, Luhn-validated credit cards, SSN, PAN, and IPv4."""
    findings: list[Finding] = []
    matched_ranges: list[tuple[int, int]] = []

    def _overlaps(start: int, end: int) -> bool:
        return any(start < m_end and end > m_start for m_start, m_end in matched_ranges)

    # 1. Credit Cards (Luhn validated)
    for match in _CREDIT_CARD_RE.finditer(text):
        raw = match.group(0).strip()
        digits = "".join(ch for ch in raw if ch.isdigit())
        if len(digits) < 13 or len(digits) > 19:
            continue
        if not luhn_check(digits):
            continue
        start, end = match.span()
        # Trim trailing spaces captured by regex
        actual_text = text[start:end]
        rstrip_len = len(actual_text) - len(actual_text.rstrip(" -"))
        end -= rstrip_len
        findings.append(
            Finding(
                entity_type="CREDIT_CARD",
                category=EntityCategory.PII,
                severity=Severity.CRITICAL,
                start=start,
                end=end,
                value=text[start:end],
                confidence=0.99,
                description="Luhn-validated payment card number",
            )
        )
        matched_ranges.append((start, end))

    # 2. US SSN
    for match in _SSN_RE.finditer(text):
        start, end = match.span()
        if _overlaps(start, end):
            continue
        findings.append(
            Finding(
                entity_type="SSN",
                category=EntityCategory.PII,
                severity=Severity.CRITICAL,
                start=start,
                end=end,
                value=match.group(0),
                confidence=0.92,
                description="US Social Security Number",
            )
        )
        matched_ranges.append((start, end))

    # 3. Indian PAN Card
    for match in _PAN_RE.finditer(text):
        start, end = match.span()
        if _overlaps(start, end):
            continue
        findings.append(
            Finding(
                entity_type="PAN",
                category=EntityCategory.PII,
                severity=Severity.HIGH,
                start=start,
                end=end,
                value=match.group(0),
                confidence=0.94,
                description="Indian Permanent Account Number (PAN)",
            )
        )
        matched_ranges.append((start, end))

    # 4. Email Addresses
    for match in _EMAIL_RE.finditer(text):
        start, end = match.span()
        if _overlaps(start, end):
            continue
        findings.append(
            Finding(
                entity_type="EMAIL",
                category=EntityCategory.PII,
                severity=Severity.MEDIUM,
                start=start,
                end=end,
                value=match.group(0),
                confidence=0.97,
                description="Email address",
            )
        )
        matched_ranges.append((start, end))

    # 5. Phone Numbers
    for match in _PHONE_RE.finditer(text):
        start, end = match.span()
        if _overlaps(start, end):
            continue
        findings.append(
            Finding(
                entity_type="PHONE",
                category=EntityCategory.PII,
                severity=Severity.MEDIUM,
                start=start,
                end=end,
                value=match.group(0),
                confidence=0.85,
                description="Phone number",
            )
        )
        matched_ranges.append((start, end))

    # 6. IPv4 Addresses (ignore loopback 127.x and unspecified 0.0.0.0)
    for match in _IPV4_RE.finditer(text):
        start, end = match.span()
        if _overlaps(start, end):
            continue
        candidate = match.group(0)
        try:
            ip = ipaddress.IPv4Address(candidate)
        except ipaddress.AddressValueError:
            continue
        if ip.is_loopback or ip.is_unspecified:
            continue
        findings.append(
            Finding(
                entity_type="IP_ADDRESS",
                category=EntityCategory.PII,
                severity=Severity.LOW,
                start=start,
                end=end,
                value=candidate,
                confidence=0.88,
                description="IPv4 address",
            )
        )
        matched_ranges.append((start, end))

    return findings
