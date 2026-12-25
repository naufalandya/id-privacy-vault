"""Core application use cases: ScrubAndTokenize, RehydrateOutput, and AuditLedger."""

from __future__ import annotations

import hashlib
import re
import time
import uuid
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Sequence

from id_privacy_vault.application.masking import mask_entity_value
from id_privacy_vault.domain.entities import (
    AuditEvent,
    EntityType,
    LedgerEntry,
    LedgerVerificationResult,
    PiiEntity,
    RehydrateResult,
    ScrubAction,
    ScrubResult,
    TokenReplacement,
)
from id_privacy_vault.domain.exceptions import (
    CrossTenantAccessError,
    RehydrationNotAllowedError,
    RetentionPolicyViolationError,
    TokenExpiredError,
    TokenNotFoundError,
)
from id_privacy_vault.domain.ports import (
    AuditLedgerPort,
    EntityRecognizerPort,
    PolicyRepositoryPort,
    TokenVaultPort,
)

TOKEN_PATTERN = re.compile(r"<TOK:([A-Z_]+):([0-9a-f]{8,16})>")

_ENTITY_PRIORITY: dict[EntityType, int] = {
    EntityType.PAYMENT_CARD: 8,
    EntityType.NIK: 7,
    EntityType.NPWP: 6,
    EntityType.PASSPORT: 5,
    EntityType.BANK_ACCOUNT: 4,
    EntityType.MSISDN: 3,
    EntityType.EMAIL: 2,
    EntityType.ID_ADDRESS: 1,
}


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _utc_now(now_utc: datetime | None = None) -> datetime:
    if now_utc is None:
        return datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        return now_utc.replace(tzinfo=timezone.utc)
    return now_utc.astimezone(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _resolve_overlaps(entities: list[PiiEntity]) -> list[PiiEntity]:
    """Resolve overlapping detections deterministically by confidence, priority, and span length."""
    if not entities:
        return []

    ranked = sorted(
        entities,
        key=lambda e: (
            -round(e.confidence, 2),
            -_ENTITY_PRIORITY.get(e.entity_type, 0),
            -e.length,
            e.start,
        ),
    )

    selected: list[PiiEntity] = []
    for candidate in ranked:
        overlaps = any(
            not (candidate.end <= existing.start or candidate.start >= existing.end)
            for existing in selected
        )
        if not overlaps:
            selected.append(candidate)

    selected.sort(key=lambda e: e.start)
    return selected


class AuditLedgerUseCase:
    """Enforces retention-window compliance and appends privacy-safe WORM audit records."""

    def __init__(
        self,
        ledger: AuditLedgerPort,
        min_retention_days: int = 365,
    ) -> None:
        self._ledger = ledger
        self._min_retention_days = min_retention_days

    @property
    def min_retention_days(self) -> int:
        return self._min_retention_days

    def record_event(
        self,
        *,
        event_type: str,
        tenant_id: str,
        session_id: str,
        route_name: str,
        entity_counts: dict[str, int],
        tokens_touched: Sequence[str],
        input_text: str,
        output_text: str,
        retention_days: int = 365,
        status: str = "OK",
        reason: str = "",
        now_utc: datetime | None = None,
    ) -> LedgerEntry:
        """Validate retention policy and append a zero-raw-PII audit event."""
        if retention_days < self._min_retention_days:
            raise RetentionPolicyViolationError(
                f"Retention window {retention_days} days is below the mandatory "
                f"minimum of {self._min_retention_days} days."
            )

        now = _utc_now(now_utc)
        expires = now + timedelta(days=retention_days)
        event = AuditEvent(
            event_id=f"evt_{uuid.uuid4().hex[:16]}",
            timestamp_utc=_iso_utc(now),
            event_type=event_type,
            tenant_id=tenant_id,
            session_id=session_id,
            route_name=route_name,
            entity_counts=dict(sorted(entity_counts.items())),
            tokens_touched=tuple(tokens_touched),
            input_sha256=_sha256_hex(input_text),
            output_sha256=_sha256_hex(output_text),
            retention_days=retention_days,
            retention_expires_utc=_iso_utc(expires),
            status=status,
            reason=reason,
        )
        return self._ledger.append(event)

    def verify_ledger(
        self, min_retention_days: int | None = None
    ) -> LedgerVerificationResult:
        """Verify hash-chain continuity, Ed25519 signatures, and retention compliance."""
        target_retention = (
            self._min_retention_days
            if min_retention_days is None
            else min_retention_days
        )
        return self._ledger.verify(min_retention_days=target_retention)

    def list_entries(self) -> list[LedgerEntry]:
        return self._ledger.read_entries()


class ScrubAndTokenizeUseCase:
    """Detects Indonesian PII, enforces per-route policies, and emits zero-PII audit records."""

    def __init__(
        self,
        recognizers: Sequence[EntityRecognizerPort],
        policy_repo: PolicyRepositoryPort,
        token_vault: TokenVaultPort,
        audit_use_case: AuditLedgerUseCase | None = None,
    ) -> None:
        self._recognizers = tuple(recognizers)
        self._policy_repo = policy_repo
        self._token_vault = token_vault
        self._audit = audit_use_case

    def execute(
        self,
        *,
        text: str,
        tenant_id: str,
        session_id: str,
        route_name: str = "enterprise-standard",
        now_utc: datetime | None = None,
    ) -> ScrubResult:
        """Scrub text according to route policy and return a raw-PII-free ScrubResult."""
        t0 = time.perf_counter()
        policy = self._policy_repo.get_policy(route_name)
        now = _utc_now(now_utc)

        raw_entities: list[PiiEntity] = []
        for recognizer in self._recognizers:
            raw_entities.extend(recognizer.detect(text))

        resolved = _resolve_overlaps(raw_entities)

        chunks: list[str] = []
        cursor = 0
        entity_counter: Counter[str] = Counter()
        actions_applied: dict[str, str] = {}
        tokens_issued: list[str] = []
        replacements: list[TokenReplacement] = []

        for entity in resolved:
            chunks.append(text[cursor : entity.start])
            action = policy.action_for(entity.entity_type)

            if action == ScrubAction.TOKENIZE:
                replacement = self._token_vault.tokenize(
                    tenant_id=tenant_id,
                    session_id=session_id,
                    entity_type=entity.entity_type,
                    plaintext=entity.text,
                    ttl_seconds=policy.token_ttl_seconds,
                    now_utc=now,
                )
                if replacement not in tokens_issued:
                    tokens_issued.append(replacement)
            elif action == ScrubAction.MASK:
                replacement = mask_entity_value(entity.entity_type, entity.text)
            elif action == ScrubAction.REDACT:
                replacement = f"[REDACTED:{entity.entity_type.value}]"
            else:
                replacement = entity.text

            chunks.append(replacement)
            cursor = entity.end

            type_key = entity.entity_type.value
            entity_counter[type_key] += 1
            actions_applied[type_key] = action.value
            replacements.append(
                TokenReplacement(
                    replacement=replacement,
                    entity_type=entity.entity_type,
                    action=action,
                    start=entity.start,
                    end=entity.end,
                    original_length=entity.length,
                )
            )

        chunks.append(text[cursor:])
        scrubbed_text = "".join(chunks)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0

        audit_entry_hash: str | None = None
        if self._audit is not None:
            entry = self._audit.record_event(
                event_type="SCRUB",
                tenant_id=tenant_id,
                session_id=session_id,
                route_name=policy.route_name,
                entity_counts=dict(entity_counter),
                tokens_touched=tokens_issued,
                input_text=text,
                output_text=scrubbed_text,
                retention_days=policy.retention_days,
                status="OK",
                now_utc=now,
            )
            audit_entry_hash = entry.entry_hash

        return ScrubResult(
            scrubbed_text=scrubbed_text,
            route_name=policy.route_name,
            tenant_id=tenant_id,
            session_id=session_id,
            entity_counts=dict(sorted(entity_counter.items())),
            actions_applied=dict(sorted(actions_applied.items())),
            tokens_issued=tuple(tokens_issued),
            replacements=tuple(replacements),
            processing_ms=round(elapsed_ms, 4),
            audit_entry_hash=audit_entry_hash,
            policy_compliant=True,
        )


class RehydrateOutputUseCase:
    """Safely rehydrates reversible tokens ONLY for matching tenant, session, and active TTL."""

    def __init__(
        self,
        token_vault: TokenVaultPort,
        policy_repo: PolicyRepositoryPort | None = None,
        audit_use_case: AuditLedgerUseCase | None = None,
    ) -> None:
        self._token_vault = token_vault
        self._policy_repo = policy_repo
        self._audit = audit_use_case

    def execute(
        self,
        *,
        text: str,
        tenant_id: str,
        session_id: str,
        route_name: str | None = None,
        strict: bool = True,
        now_utc: datetime | None = None,
    ) -> RehydrateResult:
        """Rehydrate tokens in text with strict tenant/session isolation and TTL checks."""
        now = _utc_now(now_utc)
        retention_days = 365

        if route_name is not None and self._policy_repo is not None:
            policy = self._policy_repo.get_policy(route_name)
            retention_days = policy.retention_days
            if not policy.allow_rehydration:
                self._record_denied(
                    tenant_id=tenant_id,
                    session_id=session_id,
                    route_name=route_name,
                    tokens=(),
                    input_text=text,
                    retention_days=retention_days,
                    reason="rehydration_disallowed_by_route_policy",
                    now_utc=now,
                )
                raise RehydrationNotAllowedError(
                    f"Route '{route_name}' does not allow reversible rehydration."
                )

        matches = list(TOKEN_PATTERN.finditer(text))
        unique_tokens: list[str] = []
        for match in matches:
            tok = match.group(0)
            if tok not in unique_tokens:
                unique_tokens.append(tok)

        resolved_map: dict[str, str] = {}
        unresolved: list[str] = []

        for token in unique_tokens:
            try:
                plaintext = self._token_vault.detokenize(
                    tenant_id=tenant_id,
                    session_id=session_id,
                    token=token,
                    now_utc=now,
                )
                resolved_map[token] = plaintext
            except CrossTenantAccessError:
                self._record_denied(
                    tenant_id=tenant_id,
                    session_id=session_id,
                    route_name=route_name or "direct-rehydrate",
                    tokens=(token,),
                    input_text=text,
                    retention_days=retention_days,
                    reason="cross_tenant_or_session_mismatch",
                    now_utc=now,
                )
                raise
            except TokenExpiredError:
                self._record_denied(
                    tenant_id=tenant_id,
                    session_id=session_id,
                    route_name=route_name or "direct-rehydrate",
                    tokens=(token,),
                    input_text=text,
                    retention_days=retention_days,
                    reason="token_ttl_expired",
                    now_utc=now,
                )
                raise
            except TokenNotFoundError:
                if strict:
                    self._record_denied(
                        tenant_id=tenant_id,
                        session_id=session_id,
                        route_name=route_name or "direct-rehydrate",
                        tokens=(token,),
                        input_text=text,
                        retention_days=retention_days,
                        reason="token_not_found",
                        now_utc=now,
                    )
                    raise
                unresolved.append(token)

        def _replace(match: re.Match[str]) -> str:
            tok = match.group(0)
            return resolved_map.get(tok, tok)

        rehydrated_text = TOKEN_PATTERN.sub(_replace, text)

        entity_counts: Counter[str] = Counter()
        for tok in resolved_map:
            m = TOKEN_PATTERN.fullmatch(tok)
            if m:
                entity_counts[m.group(1)] += 1

        audit_entry_hash: str | None = None
        if self._audit is not None:
            entry = self._audit.record_event(
                event_type="REHYDRATE",
                tenant_id=tenant_id,
                session_id=session_id,
                route_name=route_name or "direct-rehydrate",
                entity_counts=dict(entity_counts),
                tokens_touched=tuple(resolved_map.keys()),
                input_text=text,
                output_text=rehydrated_text,
                retention_days=retention_days,
                status="OK",
                now_utc=now,
            )
            audit_entry_hash = entry.entry_hash

        return RehydrateResult(
            rehydrated_text=rehydrated_text,
            tenant_id=tenant_id,
            session_id=session_id,
            tokens_resolved=len(resolved_map),
            tokens_unresolved=tuple(unresolved),
            audit_entry_hash=audit_entry_hash,
        )

    def _record_denied(
        self,
        *,
        tenant_id: str,
        session_id: str,
        route_name: str,
        tokens: Sequence[str],
        input_text: str,
        retention_days: int,
        reason: str,
        now_utc: datetime,
    ) -> None:
        if self._audit is None:
            return
        self._audit.record_event(
            event_type="REHYDRATE_DENIED",
            tenant_id=tenant_id,
            session_id=session_id,
            route_name=route_name,
            entity_counts={},
            tokens_touched=tokens,
            input_text=input_text,
            output_text="",
            retention_days=retention_days,
            status="DENIED",
            reason=reason,
            now_utc=now_utc,
        )
