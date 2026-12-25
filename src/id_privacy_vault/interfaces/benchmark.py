"""Real precision/recall evaluation, throughput benchmark, and WORM ledger audit generator."""

from __future__ import annotations

import dataclasses
import json
import platform
import statistics
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from id_privacy_vault.application.use_cases import (
    AuditLedgerUseCase,
    RehydrateOutputUseCase,
    ScrubAndTokenizeUseCase,
)
from id_privacy_vault.domain.entities import EntityType
from id_privacy_vault.domain.exceptions import CrossTenantAccessError
from id_privacy_vault.infrastructure.audit_ledger import WormJsonlAuditLedger
from id_privacy_vault.infrastructure.evaluation_corpus import (
    EvaluationSample,
    build_evaluation_corpus,
)
from id_privacy_vault.infrastructure.policies import InMemoryPolicyRepository
from id_privacy_vault.infrastructure.recognizers import build_default_recognizers
from id_privacy_vault.infrastructure.vault import AesGcmTokenVault

__all__ = ["EvaluationSample", "build_evaluation_corpus", "run_benchmark"]


def run_benchmark(
    *,
    iterations: int = 1000,
    reports_dir: Path | None = None,
) -> dict[str, object]:
    """Execute accuracy evaluation, throughput benchmark, and WORM ledger audit generation."""
    recognizers = build_default_recognizers()
    policy_repo = InMemoryPolicyRepository()
    corpus = build_evaluation_corpus()

    # 1. Precision / Recall / F1 evaluation
    from id_privacy_vault.application.use_cases import _resolve_overlaps

    stats: dict[str, dict[str, int]] = {
        et.value: {"tp": 0, "fp": 0, "fn": 0} for et in EntityType
    }
    total_positive_entities = 0
    total_hard_negatives = 0
    hard_negative_fps = 0
    error_diagnostics: list[str] = []

    for sample in corpus:
        total_positive_entities += sum(len(v) for v in sample.expected.values())
        total_hard_negatives += len(sample.hard_negatives)
        raw_hits = []
        for rec in recognizers:
            raw_hits.extend(rec.detect(sample.text))
        resolved = _resolve_overlaps(raw_hits)

        predicted_by_type: dict[EntityType, list[str]] = {et: [] for et in EntityType}
        for ent in resolved:
            predicted_by_type[ent.entity_type].append(ent.text)

        for et in EntityType:
            expected_vals = list(sample.expected.get(et, []))
            pred_vals = list(predicted_by_type[et])
            # Multiset matching
            remaining_expected = list(expected_vals)
            for p in pred_vals:
                if p in remaining_expected:
                    stats[et.value]["tp"] += 1
                    remaining_expected.remove(p)
                else:
                    stats[et.value]["fp"] += 1
                    if not sample.expected:
                        hard_negative_fps += 1
                    error_diagnostics.append(
                        f"FP [{sample.sample_id}] {et.value}: {p!r}"
                    )
            for missed in remaining_expected:
                stats[et.value]["fn"] += 1
                error_diagnostics.append(
                    f"FN [{sample.sample_id}] {et.value}: {missed!r}"
                )

    hard_negative_rejection_rate = (
        max(0.0, (total_hard_negatives - hard_negative_fps) / total_hard_negatives)
        if total_hard_negatives > 0
        else 1.0
    )

    per_entity_metrics: dict[str, dict[str, float | int]] = {}
    total_tp = total_fp = total_fn = 0
    for et_name, counts in stats.items():
        tp, fp, fn = counts["tp"], counts["fp"], counts["fn"]
        total_tp += tp
        total_fp += fp
        total_fn += fn
        precision = tp / (tp + fp) if (tp + fp) > 0 else 1.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 1.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )
        per_entity_metrics[et_name] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
        }

    overall_precision = total_tp / (total_tp + total_fp) if (total_tp + total_fp) else 1.0
    overall_recall = total_tp / (total_tp + total_fn) if (total_tp + total_fn) else 1.0
    overall_f1 = (
        2 * overall_precision * overall_recall / (overall_precision + overall_recall)
        if (overall_precision + overall_recall)
        else 0.0
    )

    # 2. High-throughput scrubbing + tokenization + rehydration benchmark
    bench_prompt = (
        "Tiket pelanggan: NIK 3174055508920003, NPWP 01.234.567.8-012.000, "
        "HP +62 812-3456-7890, email dewi.kartika@contoh.co.id, "
        "rekening BCA 1234567890, kartu 4539-1488-0343-6467, "
        "alamat Jl. Jenderal Sudirman No. 45 RT 002/RW 004 Jakarta Selatan 12190."
    )
    vault = AesGcmTokenVault()
    scrub_uc = ScrubAndTokenizeUseCase(
        recognizers=recognizers,
        policy_repo=policy_repo,
        token_vault=vault,
        audit_use_case=None,
    )
    rehydrate_uc = RehydrateOutputUseCase(
        token_vault=vault,
        policy_repo=policy_repo,
        audit_use_case=None,
    )

    scrub_latencies_ms: list[float] = []
    rehydrate_latencies_ms: list[float] = []

    t_start = time.perf_counter()
    for i in range(iterations):
        sid = f"bench-sess-{i % 50}"
        t0 = time.perf_counter()
        res = scrub_uc.execute(
            text=bench_prompt,
            tenant_id="tenant-bench",
            session_id=sid,
            route_name="enterprise-standard",
        )
        scrub_latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        t1 = time.perf_counter()
        rehydrate_uc.execute(
            text=res.scrubbed_text,
            tenant_id="tenant-bench",
            session_id=sid,
            route_name="enterprise-standard",
        )
        rehydrate_latencies_ms.append((time.perf_counter() - t1) * 1000.0)
    total_wall_s = time.perf_counter() - t_start

    scrub_total_s = sum(scrub_latencies_ms) / 1000.0
    rehydrate_total_s = sum(rehydrate_latencies_ms) / 1000.0
    scrub_docs_per_sec = iterations / scrub_total_s if scrub_total_s > 0 else 0.0
    rehydrate_docs_per_sec = iterations / rehydrate_total_s if rehydrate_total_s > 0 else 0.0
    chars_per_sec = (iterations * len(bench_prompt)) / scrub_total_s if scrub_total_s > 0 else 0.0

    def _percentile(values: list[float], pct: float) -> float:
        ordered = sorted(values)
        idx = min(len(ordered) - 1, max(0, int(round((pct / 100.0) * (len(ordered) - 1)))))
        return round(ordered[idx], 4)

    throughput_metrics = {
        "iterations": iterations,
        "prompt_chars": len(bench_prompt),
        "total_wall_seconds": round(total_wall_s, 4),
        "scrub_docs_per_sec": round(scrub_docs_per_sec, 1),
        "scrub_chars_per_sec": round(chars_per_sec, 1),
        "scrub_p50_ms": round(statistics.median(scrub_latencies_ms), 4),
        "scrub_p95_ms": _percentile(scrub_latencies_ms, 95),
        "scrub_p99_ms": _percentile(scrub_latencies_ms, 99),
        "rehydrate_docs_per_sec": round(rehydrate_docs_per_sec, 1),
        "rehydrate_p50_ms": round(statistics.median(rehydrate_latencies_ms), 4),
        "rehydrate_p95_ms": _percentile(rehydrate_latencies_ms, 95),
        "rehydrate_p99_ms": _percentile(rehydrate_latencies_ms, 99),
    }

    # 3. Real WORM Audit Ledger verification & zero-raw-PII proof
    raw_pii_sentinels = [
        "3174055508920003",
        "01.234.567.8-012.000",
        "+62 812-3456-7890",
        "dewi.kartika@contoh.co.id",
        "1234567890",
        "4539-1488-0343-6467",
        "Sudirman",
    ]
    with tempfile.TemporaryDirectory() as tmpdir:
        ledger_file = Path(tmpdir) / "sample_worm_ledger.jsonl"
        ledger = WormJsonlAuditLedger(ledger_path=ledger_file)
        audit_uc = AuditLedgerUseCase(ledger=ledger, min_retention_days=365)
        demo_vault = AesGcmTokenVault()
        demo_scrub = ScrubAndTokenizeUseCase(
            recognizers=recognizers,
            policy_repo=policy_repo,
            token_vault=demo_vault,
            audit_use_case=audit_uc,
        )
        demo_rehydrate = RehydrateOutputUseCase(
            token_vault=demo_vault,
            policy_repo=policy_repo,
            audit_use_case=audit_uc,
        )

        # Event 1: enterprise-standard scrub
        s1 = demo_scrub.execute(
            text=bench_prompt,
            tenant_id="tenant-alpha",
            session_id="sess-001",
            route_name="enterprise-standard",
        )
        # Event 2: authorized rehydration
        demo_rehydrate.execute(
            text=s1.scrubbed_text,
            tenant_id="tenant-alpha",
            session_id="sess-001",
            route_name="enterprise-standard",
        )
        # Event 3: unauthorized cross-tenant attempt (must be denied & logged)
        cross_tenant_blocked = False
        try:
            demo_rehydrate.execute(
                text=s1.scrubbed_text,
                tenant_id="tenant-beta",
                session_id="sess-001",
                route_name="enterprise-standard",
            )
        except CrossTenantAccessError:
            cross_tenant_blocked = True

        # Event 4: analytics-anon scrub
        demo_scrub.execute(
            text=bench_prompt,
            tenant_id="tenant-alpha",
            session_id="sess-002",
            route_name="analytics-anon",
        )

        verification = audit_uc.verify_ledger(min_retention_days=365)
        ledger_raw_text = ledger_file.read_text(encoding="utf-8")
        leaked_sentinels = [s for s in raw_pii_sentinels if s in ledger_raw_text]
        entries = [dataclasses.asdict(e) for e in ledger.read_entries()]

    generated_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    worm_audit_report = {
        "generated_at_utc": generated_at,
        "public_key_id": ledger.public_key_id,
        "hash_algorithm": "SHA-256",
        "signature_algorithm": "Ed25519",
        "cross_tenant_attempt_blocked": cross_tenant_blocked,
        "zero_raw_pii_verified": len(leaked_sentinels) == 0,
        "leaked_sentinels": leaked_sentinels,
        "verification": dataclasses.asdict(verification),
        "entries": entries,
    }

    summary = {
        "generated_at_utc": generated_at,
        "environment": {
            "python_version": platform.python_version(),
            "platform": platform.platform(),
        },
        "accuracy": {
            "corpus_samples": len(corpus),
            "total_positive_entities": total_positive_entities,
            "total_hard_negatives": total_hard_negatives,
            "hard_negative_fps": hard_negative_fps,
            "hard_negative_rejection_rate": round(hard_negative_rejection_rate, 4),
            "total_tp": total_tp,
            "total_fp": total_fp,
            "total_fn": total_fn,
            "micro_precision": round(overall_precision, 4),
            "micro_recall": round(overall_recall, 4),
            "micro_f1": round(overall_f1, 4),
            "per_entity": per_entity_metrics,
            "diagnostics": error_diagnostics,
        },
        "throughput": throughput_metrics,
        "worm_audit": {
            "valid": verification.valid,
            "total_entries": verification.total_entries,
            "verified_entries": verification.verified_entries,
            "retention_compliant": verification.retention_compliant,
            "zero_raw_pii_verified": len(leaked_sentinels) == 0,
            "cross_tenant_attempt_blocked": cross_tenant_blocked,
            "head_hash": verification.head_hash,
        },
    }

    if reports_dir is not None:
        reports_dir = Path(reports_dir)
        reports_dir.mkdir(parents=True, exist_ok=True)
        (reports_dir / "sample_worm_ledger_audit.json").write_text(
            json.dumps(worm_audit_report, indent=2),
            encoding="utf-8",
        )
        (reports_dir / "privacy_benchmark.md").write_text(
            _render_markdown_report(summary),
            encoding="utf-8",
        )

    return summary


def _render_markdown_report(summary: dict[str, object]) -> str:
    acc = summary["accuracy"]
    thr = summary["throughput"]
    worm = summary["worm_audit"]
    env = summary["environment"]

    assert isinstance(acc, dict)
    assert isinstance(thr, dict)
    assert isinstance(worm, dict)
    assert isinstance(env, dict)

    lines = [
        "# id-privacy-vault Benchmark & Verification Report",
        "",
        f"- **Generated (UTC):** `{summary['generated_at_utc']}`",
        f"- **Runtime:** Python `{env['python_version']}` on `{env['platform']}`",
        "",
        "## 1. Indonesian PII Recognizer Accuracy (Synthetic Corpus + Hard Negatives)",
        "",
        f"- **Corpus Scope:** `{acc['corpus_samples']}` documents — "
        f"`{acc['total_positive_entities']}` positive Indonesian PII entities across 8 entity types + "
        f"`{acc['total_hard_negatives']}` adversarial hard negatives "
        f"(`{acc['total_positive_entities'] + acc['total_hard_negatives']}` total evaluated cases)",
        f"- **Hard-Negative Rejection Rate:** `{acc['hard_negative_rejection_rate'] * 100:.2f}%` "
        f"(`{acc['hard_negative_fps']}` false positives on `{acc['total_hard_negatives']}` adversarial traps)",
        "",
        "| Entity Type | TP | FP | FN | Precision | Recall | F1 |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    per_entity = acc["per_entity"]
    assert isinstance(per_entity, dict)
    for et_name, m in per_entity.items():
        lines.append(
            f"| `{et_name}` | {m['tp']} | {m['fp']} | {m['fn']} | "
            f"{m['precision']:.4f} | {m['recall']:.4f} | {m['f1']:.4f} |"
        )
    lines.extend(
        [
            f"| **Overall (Micro)** | **{acc['total_tp']}** | **{acc['total_fp']}** | "
            f"**{acc['total_fn']}** | **{acc['micro_precision']:.4f}** | "
            f"**{acc['micro_recall']:.4f}** | **{acc['micro_f1']:.4f}** |",
            "",
            "## 2. Throughput & Latency Benchmark",
            "",
            f"- **Iterations:** `{thr['iterations']}` multi-entity Indonesian prompts (`{thr['prompt_chars']}` chars each)",
            "",
            "| Operation | Throughput (docs/sec) | p50 (ms) | p95 (ms) | p99 (ms) |",
            "| --- | ---: | ---: | ---: | ---: |",
            f"| Scrub + AES-256-GCM Tokenize | {thr['scrub_docs_per_sec']:,.1f} | "
            f"{thr['scrub_p50_ms']:.4f} | {thr['scrub_p95_ms']:.4f} | {thr['scrub_p99_ms']:.4f} |",
            f"| Authenticated Rehydrate | {thr['rehydrate_docs_per_sec']:,.1f} | "
            f"{thr['rehydrate_p50_ms']:.4f} | {thr['rehydrate_p95_ms']:.4f} | {thr['rehydrate_p99_ms']:.4f} |",
            "",
            f"- **Scrubbing character throughput:** `{thr['scrub_chars_per_sec']:,.1f}` chars/sec",
            "",
            "## 3. WORM Audit Ledger Verification",
            "",
            f"- **Cryptographic Chain Valid:** `{worm['valid']}` ({worm['verified_entries']}/{worm['total_entries']} entries verified)",
            f"- **Retention Policy Compliant (>=365 days):** `{worm['retention_compliant']}`",
            f"- **Zero Raw PII in Audit Ledger:** `{worm['zero_raw_pii_verified']}`",
            f"- **Cross-Tenant Rehydration Blocked & Logged:** `{worm['cross_tenant_attempt_blocked']}`",
            f"- **Head Entry Hash (SHA-256):** `{worm['head_hash']}`",
            "",
        ]
    )
    return "\n".join(lines)
