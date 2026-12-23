"""Detection Engine package: secrets, PII, prompt injection, and redaction vault."""

from app.detection.injection import score_prompt_injection
from app.detection.pii import luhn_check, scan_pii
from app.detection.pipeline import inspect_messages, inspect_text
from app.detection.secrets import scan_secrets, shannon_entropy
from app.detection.types import EntityCategory, Finding, InjectionSignal, InspectionResult, Severity
from app.detection.vault import RedactionVault, redact_text

__all__ = [
    "EntityCategory",
    "Finding",
    "InjectionSignal",
    "InspectionResult",
    "RedactionVault",
    "Severity",
    "inspect_messages",
    "inspect_text",
    "luhn_check",
    "redact_text",
    "scan_pii",
    "scan_secrets",
    "score_prompt_injection",
    "shannon_entropy",
]
