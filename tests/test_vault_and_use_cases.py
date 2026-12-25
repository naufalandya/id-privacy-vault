"""Tests for AES-256-GCM reversible token vault, tenant isolation, TTL, and route policies."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from id_privacy_vault.application.use_cases import (
    AuditLedgerUseCase,
    RehydrateOutputUseCase,
    ScrubAndTokenizeUseCase,
)
from id_privacy_vault.domain.exceptions import (
    CrossTenantAccessError,
    RehydrationNotAllowedError,
    TokenExpiredError,
    TokenNotFoundError,
)
from id_privacy_vault.infrastructure.audit_ledger import WormJsonlAuditLedger
from id_privacy_vault.infrastructure.policies import InMemoryPolicyRepository
from id_privacy_vault.infrastructure.recognizers import build_default_recognizers
from id_privacy_vault.infrastructure.vault import AesGcmTokenVault


def _make_stack(tmp_path: Path):
    vault = AesGcmTokenVault()
    ledger = WormJsonlAuditLedger(ledger_path=tmp_path / "ledger.jsonl")
    policy_repo = InMemoryPolicyRepository()
    audit_uc = AuditLedgerUseCase(ledger=ledger, min_retention_days=365)
    scrub_uc = ScrubAndTokenizeUseCase(
        recognizers=build_default_recognizers(),
        policy_repo=policy_repo,
        token_vault=vault,
        audit_use_case=audit_uc,
    )
    rehydrate_uc = RehydrateOutputUseCase(
        token_vault=vault,
        policy_repo=policy_repo,
        audit_use_case=audit_uc,
    )
    return vault, ledger, scrub_uc, rehydrate_uc, audit_uc


def test_reversible_round_trip_and_session_coherence(tmp_path: Path) -> None:
    _, _, scrub_uc, rehydrate_uc, _ = _make_stack(tmp_path)
    text = (
        "Pelanggan NIK 3174051508900001 mengirim ulang NIK 3174051508900001 "
        "dengan HP +62 812-3456-7890 dan email budi@contoh.co.id."
    )

    scrubbed = scrub_uc.execute(
        text=text,
        tenant_id="tenant-a",
        session_id="sess-1",
        route_name="enterprise-standard",
    )

    # Zero raw PII in scrubbed output
    assert "3174051508900001" not in scrubbed.scrubbed_text
    assert "+62 812-3456-7890" not in scrubbed.scrubbed_text
    assert "budi@contoh.co.id" not in scrubbed.scrubbed_text

    # Deterministic session coherence: repeated NIK receives the exact same token
    nik_tokens = [t for t in scrubbed.tokens_issued if t.startswith("<TOK:NIK:")]
    assert len(nik_tokens) == 1
    assert scrubbed.scrubbed_text.count(nik_tokens[0]) == 2

    # Simulated LLM response referencing tokens
    llm_reply = f"Data NIK {nik_tokens[0]} telah diverifikasi untuk kontak {scrubbed.tokens_issued[1]}."
    rehydrated = rehydrate_uc.execute(
        text=llm_reply,
        tenant_id="tenant-a",
        session_id="sess-1",
        route_name="enterprise-standard",
    )
    assert "3174051508900001" in rehydrated.rehydrated_text
    assert "+62 812-3456-7890" in rehydrated.rehydrated_text
    assert rehydrated.tokens_resolved == 2


def test_cross_tenant_and_cross_session_detokenization_rejected(tmp_path: Path) -> None:
    _, ledger, scrub_uc, rehydrate_uc, _ = _make_stack(tmp_path)
    res = scrub_uc.execute(
        text="NIK saya 3174055206950004.",
        tenant_id="tenant-alpha",
        session_id="sess-100",
        route_name="strict-regulated",
    )

    # Different tenant must be rejected
    with pytest.raises(CrossTenantAccessError):
        rehydrate_uc.execute(
            text=res.scrubbed_text,
            tenant_id="tenant-beta",
            session_id="sess-100",
            route_name="strict-regulated",
        )

    # Same tenant, different session must also be rejected
    with pytest.raises(CrossTenantAccessError):
        rehydrate_uc.execute(
            text=res.scrubbed_text,
            tenant_id="tenant-alpha",
            session_id="sess-999",
            route_name="strict-regulated",
        )

    # Both denied attempts must be recorded in WORM ledger
    entries = ledger.read_entries()
    denied = [e for e in entries if e.event.event_type == "REHYDRATE_DENIED"]
    assert len(denied) == 2
    assert all(e.event.status == "DENIED" for e in denied)


def test_token_ttl_expiration_rejected_and_purgeable(tmp_path: Path) -> None:
    vault, _, scrub_uc, rehydrate_uc, _ = _make_stack(tmp_path)
    t0 = datetime(2026, 6, 1, 10, 0, 0, tzinfo=timezone.utc)

    # strict-regulated has 900s (15-min) TTL
    res = scrub_uc.execute(
        text="NIK 3174051508900001",
        tenant_id="tenant-a",
        session_id="sess-ttl",
        route_name="strict-regulated",
        now_utc=t0,
    )

    # Within TTL succeeds
    ok = rehydrate_uc.execute(
        text=res.scrubbed_text,
        tenant_id="tenant-a",
        session_id="sess-ttl",
        now_utc=t0 + timedelta(seconds=899),
    )
    assert "3174051508900001" in ok.rehydrated_text

    # After TTL expires -> TokenExpiredError
    with pytest.raises(TokenExpiredError):
        rehydrate_uc.execute(
            text=res.scrubbed_text,
            tenant_id="tenant-a",
            session_id="sess-ttl",
            now_utc=t0 + timedelta(seconds=901),
        )

    purged = vault.purge_expired(now_utc=t0 + timedelta(seconds=901))
    assert purged == 1
    with pytest.raises(TokenNotFoundError):
        rehydrate_uc.execute(
            text=res.scrubbed_text,
            tenant_id="tenant-a",
            session_id="sess-ttl",
            now_utc=t0 + timedelta(seconds=902),
        )


def test_per_route_policies_strict_vs_enterprise_vs_analytics(tmp_path: Path) -> None:
    _, _, scrub_uc, rehydrate_uc, _ = _make_stack(tmp_path)
    sample = "NIK 3174051508900001, kartu 4539-1488-0343-6467, HP +62 812-3456-7890."

    strict_res = scrub_uc.execute(
        text=sample, tenant_id="t1", session_id="s1", route_name="strict-regulated"
    )
    assert "[REDACTED:PAYMENT_CARD]" in strict_res.scrubbed_text
    assert "<TOK:NIK:" in strict_res.scrubbed_text

    ent_res = scrub_uc.execute(
        text=sample, tenant_id="t1", session_id="s2", route_name="enterprise-standard"
    )
    assert "****-****-****-6467" in ent_res.scrubbed_text
    assert "<TOK:NIK:" in ent_res.scrubbed_text

    anon_res = scrub_uc.execute(
        text=sample, tenant_id="t1", session_id="s3", route_name="analytics-anon"
    )
    assert "[REDACTED:NIK]" in anon_res.scrubbed_text
    assert "[REDACTED:PAYMENT_CARD]" in anon_res.scrubbed_text
    assert "+62 ****890" in anon_res.scrubbed_text
    assert anon_res.tokens_issued == ()

    with pytest.raises(RehydrationNotAllowedError):
        rehydrate_uc.execute(
            text=ent_res.scrubbed_text,
            tenant_id="t1",
            session_id="s2",
            route_name="analytics-anon",
        )


def test_encrypted_vault_disk_persistence_contains_zero_raw_pii(tmp_path: Path) -> None:
    vault_file = tmp_path / "vault.json"
    key_file = tmp_path / "master.key"
    policy_repo = InMemoryPolicyRepository()

    vault1 = AesGcmTokenVault(vault_path=vault_file, key_path=key_file)
    scrub1 = ScrubAndTokenizeUseCase(
        recognizers=build_default_recognizers(),
        policy_repo=policy_repo,
        token_vault=vault1,
    )
    res = scrub1.execute(
        text="NIK 3174051508900001 dan NPWP 01.234.567.8-012.000",
        tenant_id="t-disk",
        session_id="s-disk",
        route_name="enterprise-standard",
    )

    # Vault file on disk must store ciphertext only
    disk_content = vault_file.read_text(encoding="utf-8")
    assert "3174051508900001" not in disk_content
    assert "01.234.567.8-012.000" not in disk_content

    # Fresh vault instance reloads encrypted records and successfully rehydrates
    vault2 = AesGcmTokenVault(vault_path=vault_file, key_path=key_file)
    rehydrate2 = RehydrateOutputUseCase(token_vault=vault2, policy_repo=policy_repo)
    restored = rehydrate2.execute(
        text=res.scrubbed_text,
        tenant_id="t-disk",
        session_id="s-disk",
        route_name="enterprise-standard",
    )
    assert restored.rehydrated_text == "NIK 3174051508900001 dan NPWP 01.234.567.8-012.000"
