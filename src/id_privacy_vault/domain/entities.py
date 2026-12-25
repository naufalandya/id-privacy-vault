"""Domain entities and value objects for Indonesian PII privacy scrubbing and auditing.

This module intentionally contains zero third-party framework or I/O imports.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping


class EntityType(str, Enum):
    """Supported sensitive entity types with Indonesian regulatory focus."""

    NIK = "NIK"
    NPWP = "NPWP"
    MSISDN = "MSISDN"
    ID_ADDRESS = "ID_ADDRESS"
    PAYMENT_CARD = "PAYMENT_CARD"
    BANK_ACCOUNT = "BANK_ACCOUNT"
    EMAIL = "EMAIL"
    PASSPORT = "PASSPORT"


class ScrubAction(str, Enum):
    """Per-entity privacy transformation action."""

    TOKENIZE = "tokenize"
    MASK = "mask"
    REDACT = "redact"
    ALLOW = "allow"


class RouteProfile(str, Enum):
    """Built-in enterprise route privacy profiles."""

    STRICT_REGULATED = "strict-regulated"
    ENTERPRISE_STANDARD = "enterprise-standard"
    ANALYTICS_ANON = "analytics-anon"


@dataclass(frozen=True)
class PiiEntity:
    """Detected sensitive span within an input text."""

    entity_type: EntityType
    start: int
    end: int
    text: str
    confidence: float
    recognizer: str
    metadata: tuple[tuple[str, str], ...] = ()

    @property
    def length(self) -> int:
        return self.end - self.start


@dataclass(frozen=True)
class RoutePolicy:
    """Privacy enforcement policy bound to an API/LLM route."""

    route_name: str
    default_action: ScrubAction
    entity_actions: Mapping[EntityType, ScrubAction]
    token_ttl_seconds: int = 3600
    retention_days: int = 365
    allow_rehydration: bool = True
    description: str = ""

    def action_for(self, entity_type: EntityType) -> ScrubAction:
        return self.entity_actions.get(entity_type, self.default_action)


@dataclass(frozen=True)
class TokenReplacement:
    """Metadata describing a single privacy transformation (contains zero raw PII)."""

    replacement: str
    entity_type: EntityType
    action: ScrubAction
    start: int
    end: int
    original_length: int


@dataclass(frozen=True)
class ScrubResult:
    """Output of a scrubbing and tokenization operation (guaranteed free of raw PII)."""

    scrubbed_text: str
    route_name: str
    tenant_id: str
    session_id: str
    entity_counts: dict[str, int]
    actions_applied: dict[str, str]
    tokens_issued: tuple[str, ...]
    replacements: tuple[TokenReplacement, ...]
    processing_ms: float
    audit_entry_hash: str | None = None
    policy_compliant: bool = True


@dataclass(frozen=True)
class RehydrateResult:
    """Output of a controlled token rehydration operation."""

    rehydrated_text: str
    tenant_id: str
    session_id: str
    tokens_resolved: int
    tokens_unresolved: tuple[str, ...] = ()
    audit_entry_hash: str | None = None


@dataclass(frozen=True)
class AuditEvent:
    """Privacy-safe audit event recorded into the WORM ledger (zero raw PII)."""

    event_id: str
    timestamp_utc: str
    event_type: str
    tenant_id: str
    session_id: str
    route_name: str
    entity_counts: dict[str, int]
    tokens_touched: tuple[str, ...]
    input_sha256: str
    output_sha256: str
    retention_days: int
    retention_expires_utc: str
    status: str = "OK"
    reason: str = ""


@dataclass(frozen=True)
class LedgerEntry:
    """Single immutable hash-chained and digitally signed audit ledger record."""

    seq: int
    event: AuditEvent
    prev_hash: str
    entry_hash: str
    signature_b64: str
    public_key_id: str


@dataclass(frozen=True)
class LedgerVerificationResult:
    """Cryptographic verification report for a WORM audit ledger."""

    valid: bool
    total_entries: int
    verified_entries: int
    broken_lines: tuple[int, ...] = ()
    errors: tuple[str, ...] = ()
    retention_compliant: bool = True
    min_retention_days: int = 365
    head_hash: str = field(default_factory=lambda: "0" * 64)


def default_route_policies() -> dict[str, RoutePolicy]:
    """Return built-in route policies for regulated, enterprise, and analytics flows."""
    return {
        RouteProfile.STRICT_REGULATED.value: RoutePolicy(
            route_name=RouteProfile.STRICT_REGULATED.value,
            default_action=ScrubAction.REDACT,
            entity_actions={
                EntityType.NIK: ScrubAction.TOKENIZE,
                EntityType.NPWP: ScrubAction.TOKENIZE,
                EntityType.MSISDN: ScrubAction.TOKENIZE,
                EntityType.ID_ADDRESS: ScrubAction.TOKENIZE,
                EntityType.BANK_ACCOUNT: ScrubAction.TOKENIZE,
                EntityType.PASSPORT: ScrubAction.TOKENIZE,
                EntityType.EMAIL: ScrubAction.TOKENIZE,
                EntityType.PAYMENT_CARD: ScrubAction.REDACT,
            },
            token_ttl_seconds=900,
            retention_days=365,
            allow_rehydration=True,
            description=(
                "High-assurance profile for regulated workloads: reversible short-TTL "
                "tokenization for identity/contact/bank fields and permanent redaction "
                "for payment cards."
            ),
        ),
        RouteProfile.ENTERPRISE_STANDARD.value: RoutePolicy(
            route_name=RouteProfile.ENTERPRISE_STANDARD.value,
            default_action=ScrubAction.TOKENIZE,
            entity_actions={
                EntityType.NIK: ScrubAction.TOKENIZE,
                EntityType.NPWP: ScrubAction.TOKENIZE,
                EntityType.MSISDN: ScrubAction.TOKENIZE,
                EntityType.ID_ADDRESS: ScrubAction.TOKENIZE,
                EntityType.BANK_ACCOUNT: ScrubAction.TOKENIZE,
                EntityType.PASSPORT: ScrubAction.TOKENIZE,
                EntityType.EMAIL: ScrubAction.TOKENIZE,
                EntityType.PAYMENT_CARD: ScrubAction.MASK,
            },
            token_ttl_seconds=3600,
            retention_days=365,
            allow_rehydration=True,
            description=(
                "Balanced enterprise assistant profile: session-coherent reversible "
                "tokenization for Indonesian PII and last-4 masking for payment cards."
            ),
        ),
        RouteProfile.ANALYTICS_ANON.value: RoutePolicy(
            route_name=RouteProfile.ANALYTICS_ANON.value,
            default_action=ScrubAction.REDACT,
            entity_actions={
                EntityType.NIK: ScrubAction.REDACT,
                EntityType.NPWP: ScrubAction.REDACT,
                EntityType.PAYMENT_CARD: ScrubAction.REDACT,
                EntityType.BANK_ACCOUNT: ScrubAction.REDACT,
                EntityType.PASSPORT: ScrubAction.REDACT,
                EntityType.MSISDN: ScrubAction.MASK,
                EntityType.EMAIL: ScrubAction.MASK,
                EntityType.ID_ADDRESS: ScrubAction.MASK,
            },
            token_ttl_seconds=0,
            retention_days=365,
            allow_rehydration=False,
            description=(
                "Non-reversible anonymization profile for analytics, telemetry, and "
                "offline evaluation pipelines."
            ),
        ),
    }
