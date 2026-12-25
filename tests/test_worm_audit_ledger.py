"""Tamper-evident WORM hash-chained + Ed25519-signed audit ledger tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from id_privacy_vault.application.use_cases import (
    AuditLedgerUseCase,
    RehydrateOutputUseCase,
    ScrubAndTokenizeUseCase,
)
from id_privacy_vault.domain.exceptions import RetentionPolicyViolationError
from id_privacy_vault.infrastructure.audit_ledger import WormJsonlAuditLedger
from id_privacy_vault.infrastructure.policies import InMemoryPolicyRepository
from id_privacy_vault.infrastructure.recognizers import build_default_recognizers
from id_privacy_vault.infrastructure.vault import AesGcmTokenVault


def _populate_three_entries(ledger_file: Path, key_file: Path) -> WormJsonlAuditLedger:
    ledger = WormJsonlAuditLedger(ledger_path=ledger_file, key_path=key_file)
    audit_uc = AuditLedgerUseCase(ledger=ledger, min_retention_days=365)
    for idx in range(1, 4):
        audit_uc.record_event(
            event_type="SCRUB",
            tenant_id="tenant-audit",
            session_id=f"sess-{idx}",
            route_name="enterprise-standard",
            entity_counts={"NIK": 1},
            tokens_touched=(f"<TOK:NIK:0000000{idx}>",),
            input_text=f"raw-input-{idx}",
            output_text=f"scrubbed-output-{idx}",
            retention_days=365,
        )
    return ledger


def test_worm_ledger_verifies_valid_chain_and_signatures(tmp_path: Path) -> None:
    ledger = _populate_three_entries(tmp_path / "worm.jsonl", tmp_path / "ed25519.pem")
    result = ledger.verify(min_retention_days=365)

    assert result.valid is True
    assert result.total_entries == 3
    assert result.verified_entries == 3
    assert result.broken_lines == ()
    assert result.retention_compliant is True
    assert len(result.head_hash) == 64


def test_worm_ledger_detects_single_modified_byte_and_pinpoints_line(tmp_path: Path) -> None:
    ledger_file = tmp_path / "worm.jsonl"
    key_file = tmp_path / "ed25519.pem"
    ledger = _populate_three_entries(ledger_file, key_file)

    lines = ledger_file.read_text(encoding="utf-8").splitlines()
    # Tamper a single field on line 2 (index 1)
    tampered = json.loads(lines[1])
    tampered["event"]["tenant_id"] = "tenant-evil"
    lines[1] = json.dumps(tampered, sort_keys=True, separators=(",", ":"))
    ledger_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = ledger.verify(min_retention_days=365)
    assert result.valid is False
    assert result.broken_lines == (2,)
    assert any("Line 2" in err and "entry_hash mismatch" in err for err in result.errors)


def test_worm_ledger_detects_deleted_row_and_pinpoints_line(tmp_path: Path) -> None:
    ledger_file = tmp_path / "worm.jsonl"
    key_file = tmp_path / "ed25519.pem"
    ledger = _populate_three_entries(ledger_file, key_file)

    lines = ledger_file.read_text(encoding="utf-8").splitlines()
    # Delete row 2 (index 1); row 3 shifts into line 2
    del lines[1]
    ledger_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = ledger.verify(min_retention_days=365)
    assert result.valid is False
    assert result.broken_lines == (2,)
    assert any("Line 2" in err and "sequence gap" in err for err in result.errors)
    assert any("Line 2" in err and "prev_hash discontinuity" in err for err in result.errors)


def test_worm_ledger_detects_forged_recomputed_hash_without_private_key(tmp_path: Path) -> None:
    ledger_file = tmp_path / "worm.jsonl"
    key_file = tmp_path / "ed25519.pem"
    ledger = _populate_three_entries(ledger_file, key_file)

    # Attacker modifies payload AND recomputes entry_hash, but cannot forge Ed25519 signature
    from id_privacy_vault.infrastructure.audit_ledger import _canonical_entry_hash

    lines = ledger_file.read_text(encoding="utf-8").splitlines()
    rec = json.loads(lines[0])
    rec["event"]["status"] = "FORGED"
    rec["entry_hash"] = _canonical_entry_hash(
        seq=rec["seq"],
        event_dict=rec["event"],
        prev_hash=rec["prev_hash"],
        public_key_id=rec["public_key_id"],
    )
    lines[0] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    ledger_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    result = ledger.verify(min_retention_days=365)
    assert result.valid is False
    assert 1 in result.broken_lines
    assert any("invalid Ed25519 signature" in err for err in result.errors)


def test_retention_policy_enforcement(tmp_path: Path) -> None:
    ledger = WormJsonlAuditLedger(ledger_path=tmp_path / "ret.jsonl")
    audit_uc = AuditLedgerUseCase(ledger=ledger, min_retention_days=365)

    with pytest.raises(RetentionPolicyViolationError):
        audit_uc.record_event(
            event_type="SCRUB",
            tenant_id="t1",
            session_id="s1",
            route_name="enterprise-standard",
            entity_counts={},
            tokens_touched=(),
            input_text="hello",
            output_text="hello",
            retention_days=90,
        )


def test_zero_raw_pii_ever_appears_in_worm_audit_log(tmp_path: Path) -> None:
    ledger_file = tmp_path / "zero_pii.jsonl"
    ledger = WormJsonlAuditLedger(ledger_path=ledger_file)
    audit_uc = AuditLedgerUseCase(ledger=ledger, min_retention_days=365)
    vault = AesGcmTokenVault()
    policy_repo = InMemoryPolicyRepository()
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

    raw_pii_values = [
        "3174055206950004",
        "01.234.567.8-012.000",
        "+62 812-3456-7890",
        "siti.rahma@contoh.co.id",
        "1234567890",
        "4539-1488-0343-6467",
        "C8492014",
        "Sudirman",
    ]
    prompt = (
        "NIK 3174055206950004, NPWP 01.234.567.8-012.000, HP +62 812-3456-7890, "
        "email siti.rahma@contoh.co.id, BCA 1234567890, kartu 4539-1488-0343-6467, "
        "paspor C8492014, Jl. Jenderal Sudirman No. 10 RT 01/RW 02 Jakarta Selatan 12190."
    )

    scrub_res = scrub_uc.execute(
        text=prompt,
        tenant_id="tenant-zero",
        session_id="sess-zero",
        route_name="enterprise-standard",
    )
    rehydrate_uc.execute(
        text=scrub_res.scrubbed_text,
        tenant_id="tenant-zero",
        session_id="sess-zero",
        route_name="enterprise-standard",
    )

    raw_ledger_text = ledger_file.read_text(encoding="utf-8")
    for pii in raw_pii_values:
        assert pii not in raw_ledger_text, f"Raw PII leaked into audit ledger: {pii}"
