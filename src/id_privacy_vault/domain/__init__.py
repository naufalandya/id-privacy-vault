"""Pure domain layer for id-privacy-vault (zero framework or I/O dependencies)."""

from id_privacy_vault.domain.entities import (
    AuditEvent,
    EntityType,
    LedgerEntry,
    LedgerVerificationResult,
    PiiEntity,
    RehydrateResult,
    RoutePolicy,
    RouteProfile,
    ScrubAction,
    ScrubResult,
    TokenReplacement,
    default_route_policies,
)
from id_privacy_vault.domain.exceptions import (
    CrossTenantAccessError,
    LedgerTamperError,
    PrivacyVaultError,
    RehydrationNotAllowedError,
    RetentionPolicyViolationError,
    TokenExpiredError,
    TokenNotFoundError,
    UnknownRoutePolicyError,
)
from id_privacy_vault.domain.ports import (
    AuditLedgerPort,
    EntityRecognizerPort,
    PolicyRepositoryPort,
    TokenVaultPort,
)

__all__ = [
    "AuditEvent",
    "AuditLedgerPort",
    "CrossTenantAccessError",
    "EntityRecognizerPort",
    "EntityType",
    "LedgerEntry",
    "LedgerTamperError",
    "LedgerVerificationResult",
    "PiiEntity",
    "PolicyRepositoryPort",
    "PrivacyVaultError",
    "RehydrateResult",
    "RehydrationNotAllowedError",
    "RetentionPolicyViolationError",
    "RoutePolicy",
    "RouteProfile",
    "ScrubAction",
    "ScrubResult",
    "TokenExpiredError",
    "TokenNotFoundError",
    "TokenReplacement",
    "TokenVaultPort",
    "UnknownRoutePolicyError",
    "default_route_policies",
]
