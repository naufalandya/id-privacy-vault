"""FastAPI HTTP microservice for id-privacy-vault."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

from id_privacy_vault import __version__
from id_privacy_vault.application.use_cases import (
    AuditLedgerUseCase,
    RehydrateOutputUseCase,
    ScrubAndTokenizeUseCase,
)
from id_privacy_vault.domain.exceptions import (
    CrossTenantAccessError,
    RehydrationNotAllowedError,
    RetentionPolicyViolationError,
    TokenExpiredError,
    TokenNotFoundError,
    UnknownRoutePolicyError,
)
from id_privacy_vault.infrastructure.audit_ledger import WormJsonlAuditLedger
from id_privacy_vault.infrastructure.policies import InMemoryPolicyRepository
from id_privacy_vault.infrastructure.recognizers import build_default_recognizers
from id_privacy_vault.infrastructure.vault import AesGcmTokenVault


class ScrubRequest(BaseModel):
    text: str = Field(..., min_length=1, description="Input text containing potential PII.")
    tenant_id: str = Field(..., min_length=1, description="Tenant isolation identifier.")
    session_id: str = Field(..., min_length=1, description="Session coherence identifier.")
    route_name: str = Field(
        default="enterprise-standard",
        description="Per-route privacy policy (strict-regulated | enterprise-standard | analytics-anon).",
    )


class ScrubResponse(BaseModel):
    scrubbed_text: str
    route_name: str
    tenant_id: str
    session_id: str
    entity_counts: dict[str, int]
    actions_applied: dict[str, str]
    tokens_issued: list[str]
    processing_ms: float
    audit_entry_hash: str | None = None
    policy_compliant: bool = True


class RehydrateRequest(BaseModel):
    text: str = Field(..., min_length=1, description="Tokenized text to rehydrate.")
    tenant_id: str = Field(..., min_length=1, description="Caller tenant identifier.")
    session_id: str = Field(..., min_length=1, description="Caller session identifier.")
    route_name: str | None = Field(
        default=None,
        description="Optional route policy to enforce allow_rehydration.",
    )
    strict: bool = Field(
        default=True,
        description="When true, missing tokens return HTTP 404 instead of remaining unresolved.",
    )


class RehydrateResponse(BaseModel):
    rehydrated_text: str
    tenant_id: str
    session_id: str
    tokens_resolved: int
    tokens_unresolved: list[str]
    audit_entry_hash: str | None = None


class LedgerVerifyResponse(BaseModel):
    valid: bool
    total_entries: int
    verified_entries: int
    broken_lines: list[int]
    errors: list[str]
    retention_compliant: bool
    min_retention_days: int
    head_hash: str


class HealthResponse(BaseModel):
    status: str
    version: str
    routes: list[str]
    active_tokens: int
    ledger_entries: int


def create_app(
    *,
    ledger_path: Path | None = None,
    vault: AesGcmTokenVault | None = None,
    ledger: WormJsonlAuditLedger | None = None,
    policy_repo: InMemoryPolicyRepository | None = None,
    min_retention_days: int = 365,
) -> FastAPI:
    """Create a configured FastAPI application instance."""
    resolved_policy_repo = policy_repo or InMemoryPolicyRepository()
    resolved_vault = vault or AesGcmTokenVault()

    if ledger is not None:
        resolved_ledger = ledger
    else:
        env_path = os.environ.get("ID_PRIVACY_VAULT_LEDGER_PATH")
        if ledger_path is not None:
            target_path = Path(ledger_path)
        elif env_path:
            target_path = Path(env_path)
        else:
            runtime_dir = Path(tempfile.gettempdir()) / "id_privacy_vault"
            runtime_dir.mkdir(parents=True, exist_ok=True)
            target_path = runtime_dir / "worm_audit_ledger.jsonl"
        resolved_ledger = WormJsonlAuditLedger(ledger_path=target_path)

    audit_uc = AuditLedgerUseCase(
        ledger=resolved_ledger,
        min_retention_days=min_retention_days,
    )
    scrub_uc = ScrubAndTokenizeUseCase(
        recognizers=build_default_recognizers(),
        policy_repo=resolved_policy_repo,
        token_vault=resolved_vault,
        audit_use_case=audit_uc,
    )
    rehydrate_uc = RehydrateOutputUseCase(
        token_vault=resolved_vault,
        policy_repo=resolved_policy_repo,
        audit_use_case=audit_uc,
    )

    api = FastAPI(
        title="id-privacy-vault",
        version=__version__,
        description=(
            "Reversible Indonesian PII Tokenization Engine, Per-Route Privacy Scrubber, "
            "and Tamper-Evident WORM Audit Ledger."
        ),
    )

    # Expose internals on app.state for programmatic inspection and testing
    api.state.vault = resolved_vault
    api.state.ledger = resolved_ledger
    api.state.policy_repo = resolved_policy_repo
    api.state.scrub_use_case = scrub_uc
    api.state.rehydrate_use_case = rehydrate_uc
    api.state.audit_use_case = audit_uc

    @api.get("/health", response_model=HealthResponse, tags=["system"])
    def health() -> HealthResponse:
        verification = audit_uc.verify_ledger()
        return HealthResponse(
            status="ok" if verification.valid else "degraded",
            version=__version__,
            routes=[p.route_name for p in resolved_policy_repo.list_policies()],
            active_tokens=resolved_vault.count_active(),
            ledger_entries=verification.total_entries,
        )

    @api.post("/v1/scrub", response_model=ScrubResponse, tags=["privacy"])
    def scrub(request: ScrubRequest) -> ScrubResponse:
        try:
            result = scrub_uc.execute(
                text=request.text,
                tenant_id=request.tenant_id,
                session_id=request.session_id,
                route_name=request.route_name,
            )
        except UnknownRoutePolicyError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except RetentionPolicyViolationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

        return ScrubResponse(
            scrubbed_text=result.scrubbed_text,
            route_name=result.route_name,
            tenant_id=result.tenant_id,
            session_id=result.session_id,
            entity_counts=result.entity_counts,
            actions_applied=result.actions_applied,
            tokens_issued=list(result.tokens_issued),
            processing_ms=result.processing_ms,
            audit_entry_hash=result.audit_entry_hash,
            policy_compliant=result.policy_compliant,
        )

    @api.post("/v1/rehydrate", response_model=RehydrateResponse, tags=["privacy"])
    def rehydrate(request: RehydrateRequest) -> RehydrateResponse:
        try:
            result = rehydrate_uc.execute(
                text=request.text,
                tenant_id=request.tenant_id,
                session_id=request.session_id,
                route_name=request.route_name,
                strict=request.strict,
            )
        except UnknownRoutePolicyError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except (CrossTenantAccessError, RehydrationNotAllowedError) as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except TokenNotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except TokenExpiredError as exc:
            raise HTTPException(status_code=410, detail=str(exc)) from exc

        return RehydrateResponse(
            rehydrated_text=result.rehydrated_text,
            tenant_id=result.tenant_id,
            session_id=result.session_id,
            tokens_resolved=result.tokens_resolved,
            tokens_unresolved=list(result.tokens_unresolved),
            audit_entry_hash=result.audit_entry_hash,
        )

    @api.get("/v1/ledger/verify", response_model=LedgerVerifyResponse, tags=["audit"])
    def verify_ledger(
        min_retention_days: int = Query(default=365, ge=1, le=3650),
    ) -> LedgerVerifyResponse:
        result = audit_uc.verify_ledger(min_retention_days=min_retention_days)
        return LedgerVerifyResponse(
            valid=result.valid,
            total_entries=result.total_entries,
            verified_entries=result.verified_entries,
            broken_lines=list(result.broken_lines),
            errors=list(result.errors),
            retention_compliant=result.retention_compliant,
            min_retention_days=result.min_retention_days,
            head_hash=result.head_hash,
        )

    return api


app = create_app()
