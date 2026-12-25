"""Abstract port definitions for clean architecture dependency inversion."""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime

from id_privacy_vault.domain.entities import (
    AuditEvent,
    EntityType,
    LedgerEntry,
    LedgerVerificationResult,
    PiiEntity,
    RoutePolicy,
)


class EntityRecognizerPort(ABC):
    """Contract for a high-precision PII recognizer."""

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique recognizer identifier."""

    @property
    @abstractmethod
    def entity_type(self) -> EntityType:
        """Primary entity type detected by this recognizer."""

    @abstractmethod
    def detect(self, text: str) -> list[PiiEntity]:
        """Return all detected entity spans within the input text."""


class TokenVaultPort(ABC):
    """Contract for a cryptographic tenant-scoped reversible token vault."""

    @abstractmethod
    def tokenize(
        self,
        *,
        tenant_id: str,
        session_id: str,
        entity_type: EntityType,
        plaintext: str,
        ttl_seconds: int,
        now_utc: datetime | None = None,
    ) -> str:
        """Encrypt plaintext and return a deterministic session-scoped token."""

    @abstractmethod
    def detokenize(
        self,
        *,
        tenant_id: str,
        session_id: str,
        token: str,
        now_utc: datetime | None = None,
    ) -> str:
        """Return original plaintext if tenant, session, and TTL match."""

    @abstractmethod
    def purge_expired(self, now_utc: datetime | None = None) -> int:
        """Remove expired tokens from active storage and return count removed."""


class AuditLedgerPort(ABC):
    """Contract for a tamper-evident Write-Once-Read-Many (WORM) audit ledger."""

    @abstractmethod
    def append(self, event: AuditEvent) -> LedgerEntry:
        """Append a signed, hash-chained privacy-safe audit event."""

    @abstractmethod
    def verify(self, min_retention_days: int = 365) -> LedgerVerificationResult:
        """Verify cryptographic chain integrity, signatures, and retention compliance."""

    @abstractmethod
    def read_entries(self) -> list[LedgerEntry]:
        """Read all stored audit entries in sequence order."""


class PolicyRepositoryPort(ABC):
    """Contract for resolving per-route privacy policies."""

    @abstractmethod
    def get_policy(self, route_name: str) -> RoutePolicy:
        """Return the policy bound to route_name or raise UnknownRoutePolicyError."""

    @abstractmethod
    def list_policies(self) -> list[RoutePolicy]:
        """Return all registered route policies."""
