"""FastAPI E2E tests, CLI integration tests, and high-throughput scrubbing benchmark tests."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from id_privacy_vault.infrastructure.audit_ledger import WormJsonlAuditLedger
from id_privacy_vault.infrastructure.vault import AesGcmTokenVault
from id_privacy_vault.interfaces.benchmark import run_benchmark
from id_privacy_vault.interfaces.cli import main as cli_main
from id_privacy_vault.interfaces.http.app import create_app


def test_fastapi_e2e_scrub_rehydrate_security_and_ledger_verify(tmp_path: Path) -> None:
    app = create_app(
        ledger_path=tmp_path / "api_ledger.jsonl",
        vault=AesGcmTokenVault(),
    )
    client = TestClient(app)

    # 1. Health check
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert "strict-regulated" in health.json()["routes"]

    # 2. Scrub Indonesian PII
    scrub_resp = client.post(
        "/v1/scrub",
        json={
            "text": "NIK 3174051508900001 dan HP +62 812-3456-7890 serta kartu 4539-1488-0343-6467",
            "tenant_id": "tenant-api",
            "session_id": "sess-api-1",
            "route_name": "enterprise-standard",
        },
    )
    assert scrub_resp.status_code == 200
    body = scrub_resp.json()
    assert "3174051508900001" not in body["scrubbed_text"]
    assert "****-****-****-6467" in body["scrubbed_text"]
    assert body["entity_counts"]["NIK"] == 1
    assert body["entity_counts"]["MSISDN"] == 1
    assert body["entity_counts"]["PAYMENT_CARD"] == 1
    assert body["audit_entry_hash"] is not None

    # 3. Authorized rehydration
    rehyd_ok = client.post(
        "/v1/rehydrate",
        json={
            "text": body["scrubbed_text"],
            "tenant_id": "tenant-api",
            "session_id": "sess-api-1",
            "route_name": "enterprise-standard",
        },
    )
    assert rehyd_ok.status_code == 200
    assert "3174051508900001" in rehyd_ok.json()["rehydrated_text"]
    assert "+62 812-3456-7890" in rehyd_ok.json()["rehydrated_text"]
    assert rehyd_ok.json()["tokens_resolved"] == 2

    # 4. Cross-tenant rehydration rejected with 403
    rehyd_forbidden = client.post(
        "/v1/rehydrate",
        json={
            "text": body["scrubbed_text"],
            "tenant_id": "tenant-attacker",
            "session_id": "sess-api-1",
        },
    )
    assert rehyd_forbidden.status_code == 403

    # 5. Rehydration disallowed on analytics-anon route -> 403
    rehyd_anon = client.post(
        "/v1/rehydrate",
        json={
            "text": body["scrubbed_text"],
            "tenant_id": "tenant-api",
            "session_id": "sess-api-1",
            "route_name": "analytics-anon",
        },
    )
    assert rehyd_anon.status_code == 403

    # 6. Unknown route policy -> 400
    bad_route = client.post(
        "/v1/scrub",
        json={
            "text": "NIK 3174051508900001",
            "tenant_id": "tenant-api",
            "session_id": "sess-api-1",
            "route_name": "nonexistent-route",
        },
    )
    assert bad_route.status_code == 400

    # 7. Unknown token -> 404
    missing_tok = client.post(
        "/v1/rehydrate",
        json={
            "text": "Token <TOK:NIK:deadbeef>",
            "tenant_id": "tenant-api",
            "session_id": "sess-api-1",
        },
    )
    assert missing_tok.status_code == 404

    # 8. Verify WORM ledger integrity via HTTP
    verify_resp = client.get("/v1/ledger/verify?min_retention_days=365")
    assert verify_resp.status_code == 200
    vbody = verify_resp.json()
    assert vbody["valid"] is True
    assert vbody["total_entries"] >= 4
    assert vbody["verified_entries"] == vbody["total_entries"]
    assert vbody["retention_compliant"] is True


def test_fastapi_returns_410_for_expired_token(tmp_path: Path) -> None:
    vault = AesGcmTokenVault()
    app = create_app(ledger_path=tmp_path / "ttl_ledger.jsonl", vault=vault)
    client = TestClient(app)

    # Issue a token that expired 10 seconds ago
    from id_privacy_vault.domain.entities import EntityType

    expired_token = vault.tokenize(
        tenant_id="tenant-ttl",
        session_id="sess-ttl",
        entity_type=EntityType.NIK,
        plaintext="3174051508900001",
        ttl_seconds=1,
        now_utc=datetime.now(timezone.utc) - timedelta(seconds=60),
    )

    resp = client.post(
        "/v1/rehydrate",
        json={
            "text": f"Hasil untuk {expired_token}",
            "tenant_id": "tenant-ttl",
            "session_id": "sess-ttl",
        },
    )
    assert resp.status_code == 410


def test_cli_scrub_rehydrate_and_verify_ledger_round_trip(tmp_path: Path, capsys) -> None:
    vault_file = tmp_path / "tokens.json"
    vault_key = tmp_path / "master.key"
    ledger_file = tmp_path / "audit.jsonl"
    ledger_key = tmp_path / "ed25519.pem"

    rc1 = cli_main(
        [
            "scrub",
            "--text",
            "NIK 3174055206950004 email nina@contoh.id",
            "--tenant",
            "cli-tenant",
            "--session",
            "cli-sess",
            "--vault-file",
            str(vault_file),
            "--vault-key-file",
            str(vault_key),
            "--ledger-file",
            str(ledger_file),
            "--ledger-key-file",
            str(ledger_key),
            "--json",
        ]
    )
    assert rc1 == 0
    scrub_json = json.loads(capsys.readouterr().out)
    assert "3174055206950004" not in scrub_json["scrubbed_text"]

    rc2 = cli_main(
        [
            "rehydrate",
            "--text",
            scrub_json["scrubbed_text"],
            "--tenant",
            "cli-tenant",
            "--session",
            "cli-sess",
            "--vault-file",
            str(vault_file),
            "--vault-key-file",
            str(vault_key),
            "--ledger-file",
            str(ledger_file),
            "--ledger-key-file",
            str(ledger_key),
            "--json",
        ]
    )
    assert rc2 == 0
    rehyd_json = json.loads(capsys.readouterr().out)
    assert rehyd_json["rehydrated_text"] == "NIK 3174055206950004 email nina@contoh.id"

    rc3 = cli_main(
        [
            "verify-ledger",
            "--ledger-file",
            str(ledger_file),
            "--ledger-key-file",
            str(ledger_key),
            "--json",
        ]
    )
    assert rc3 == 0
    ver_json = json.loads(capsys.readouterr().out)
    assert ver_json["valid"] is True
    assert ver_json["verified_entries"] == 2


def test_high_throughput_scrubbing_benchmark_and_corpus_accuracy(tmp_path: Path) -> None:
    summary = run_benchmark(iterations=250, reports_dir=tmp_path)
    acc = summary["accuracy"]
    thr = summary["throughput"]
    worm = summary["worm_audit"]

    assert acc["total_positive_entities"] >= 120
    assert acc["total_hard_negatives"] >= 60
    assert acc["hard_negative_fps"] == 0
    assert acc["hard_negative_rejection_rate"] == 1.0
    assert acc["micro_precision"] == 1.0
    assert acc["micro_recall"] == 1.0
    assert acc["micro_f1"] == 1.0
    assert acc["total_fp"] == 0
    assert acc["total_fn"] == 0
    for et_metrics in acc["per_entity"].values():
        assert et_metrics["tp"] >= 10
        assert et_metrics["fp"] == 0
        assert et_metrics["fn"] == 0

    assert thr["scrub_docs_per_sec"] > 200.0
    assert thr["rehydrate_docs_per_sec"] > 500.0

    assert worm["valid"] is True
    assert worm["zero_raw_pii_verified"] is True
    assert worm["cross_tenant_attempt_blocked"] is True
    assert (tmp_path / "privacy_benchmark.md").exists()
    assert (tmp_path / "sample_worm_ledger_audit.json").exists()
