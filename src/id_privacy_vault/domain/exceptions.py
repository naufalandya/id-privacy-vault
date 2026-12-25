"""Domain exception hierarchy for id-privacy-vault."""

from __future__ import annotations


class PrivacyVaultError(Exception):
    """Base exception for all privacy vault domain errors."""


class UnknownRoutePolicyError(PrivacyVaultError):
    """Raised when a requested route privacy policy does not exist."""


class CrossTenantAccessError(PrivacyVaultError):
    """Raised when detokenization is attempted with a mismatched tenant or session."""


class TokenExpiredError(PrivacyVaultError):
    """Raised when attempting to rehydrate a token whose TTL has elapsed."""


class TokenNotFoundError(PrivacyVaultError):
    """Raised when a referenced token does not exist in the vault."""


class RehydrationNotAllowedError(PrivacyVaultError):
    """Raised when the route policy forbids reversible detokenization."""


class RetentionPolicyViolationError(PrivacyVaultError):
    """Raised when an audit event violates the mandatory retention window."""


class LedgerTamperError(PrivacyVaultError):
    """Raised when tamper verification detects corrupted or forged ledger records."""
