"""Command-line interface for id-privacy-vault (scrub, rehydrate, verify-ledger, benchmark)."""

from __future__ import annotations

import argparse
import dataclasses
import json
import sys
from pathlib import Path

from id_privacy_vault.application.use_cases import (
    AuditLedgerUseCase,
    RehydrateOutputUseCase,
    ScrubAndTokenizeUseCase,
)
from id_privacy_vault.domain.exceptions import PrivacyVaultError
from id_privacy_vault.infrastructure.audit_ledger import WormJsonlAuditLedger
from id_privacy_vault.infrastructure.policies import InMemoryPolicyRepository
from id_privacy_vault.infrastructure.recognizers import build_default_recognizers
from id_privacy_vault.infrastructure.vault import AesGcmTokenVault
from id_privacy_vault.interfaces.benchmark import run_benchmark


def _read_text_arg(text: str | None, file_path: str | None) -> str:
    if text is not None:
        return text
    if file_path is not None:
        return Path(file_path).read_text(encoding="utf-8")
    if not sys.stdin.isatty():
        return sys.stdin.read()
    raise ValueError("Provide either --text, --file, or stdin input.")


def _build_services(
    vault_file: Path,
    vault_key_file: Path,
    ledger_file: Path,
    ledger_key_file: Path,
) -> tuple[ScrubAndTokenizeUseCase, RehydrateOutputUseCase, AuditLedgerUseCase]:
    vault = AesGcmTokenVault(vault_path=vault_file, key_path=vault_key_file)
    ledger = WormJsonlAuditLedger(ledger_path=ledger_file, key_path=ledger_key_file)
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
    return scrub_uc, rehydrate_uc, audit_uc


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="id-privacy-vault",
        description="Indonesian PII Tokenization Engine, Privacy Scrubber & WORM Audit Ledger.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # scrub
    p_scrub = subparsers.add_parser("scrub", help="Detect and scrub/tokenize Indonesian PII.")
    p_scrub.add_argument("--text", help="Input text to scrub.")
    p_scrub.add_argument("--file", help="Path to UTF-8 text file to scrub.")
    p_scrub.add_argument("--tenant", default="default-tenant", help="Tenant identifier.")
    p_scrub.add_argument("--session", default="default-session", help="Session identifier.")
    p_scrub.add_argument(
        "--route",
        default="enterprise-standard",
        choices=["strict-regulated", "enterprise-standard", "analytics-anon"],
        help="Per-route privacy policy.",
    )
    p_scrub.add_argument("--vault-file", default=".vault/tokens.json")
    p_scrub.add_argument("--vault-key-file", default=".vault/master.key")
    p_scrub.add_argument("--ledger-file", default=".vault/audit_ledger.jsonl")
    p_scrub.add_argument("--ledger-key-file", default=".vault/ledger_ed25519.pem")
    p_scrub.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    # rehydrate
    p_rehyd = subparsers.add_parser("rehydrate", help="Rehydrate reversible tokens.")
    p_rehyd.add_argument("--text", help="Tokenized text to rehydrate.")
    p_rehyd.add_argument("--file", help="Path to UTF-8 file containing tokens.")
    p_rehyd.add_argument("--tenant", default="default-tenant", help="Tenant identifier.")
    p_rehyd.add_argument("--session", default="default-session", help="Session identifier.")
    p_rehyd.add_argument("--route", default=None, help="Optional route policy to enforce.")
    p_rehyd.add_argument("--non-strict", action="store_true", help="Leave unknown tokens as-is.")
    p_rehyd.add_argument("--vault-file", default=".vault/tokens.json")
    p_rehyd.add_argument("--vault-key-file", default=".vault/master.key")
    p_rehyd.add_argument("--ledger-file", default=".vault/audit_ledger.jsonl")
    p_rehyd.add_argument("--ledger-key-file", default=".vault/ledger_ed25519.pem")
    p_rehyd.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    # verify-ledger
    p_ver = subparsers.add_parser(
        "verify-ledger", help="Verify SHA-256 hash chain, Ed25519 signatures, and retention."
    )
    p_ver.add_argument("--ledger-file", default=".vault/audit_ledger.jsonl")
    p_ver.add_argument("--ledger-key-file", default=".vault/ledger_ed25519.pem")
    p_ver.add_argument("--min-retention-days", type=int, default=365)
    p_ver.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    # benchmark
    p_bench = subparsers.add_parser(
        "benchmark", help="Run recognizer precision/recall, throughput, and WORM audit benchmark."
    )
    p_bench.add_argument("--iterations", type=int, default=1000)
    p_bench.add_argument("--reports-dir", default="reports")
    p_bench.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "scrub":
            text = _read_text_arg(args.text, args.file)
            scrub_uc, _, _ = _build_services(
                Path(args.vault_file),
                Path(args.vault_key_file),
                Path(args.ledger_file),
                Path(args.ledger_key_file),
            )
            res = scrub_uc.execute(
                text=text,
                tenant_id=args.tenant,
                session_id=args.session,
                route_name=args.route,
            )
            if args.as_json:
                print(json.dumps(dataclasses.asdict(res), indent=2))
            else:
                print(res.scrubbed_text)
            return 0

        if args.command == "rehydrate":
            text = _read_text_arg(args.text, args.file)
            _, rehydrate_uc, _ = _build_services(
                Path(args.vault_file),
                Path(args.vault_key_file),
                Path(args.ledger_file),
                Path(args.ledger_key_file),
            )
            res = rehydrate_uc.execute(
                text=text,
                tenant_id=args.tenant,
                session_id=args.session,
                route_name=args.route,
                strict=not args.non_strict,
            )
            if args.as_json:
                print(json.dumps(dataclasses.asdict(res), indent=2))
            else:
                print(res.rehydrated_text)
            return 0

        if args.command == "verify-ledger":
            ledger = WormJsonlAuditLedger(
                ledger_path=Path(args.ledger_file),
                key_path=Path(args.ledger_key_file),
            )
            audit_uc = AuditLedgerUseCase(
                ledger=ledger, min_retention_days=args.min_retention_days
            )
            ver = audit_uc.verify_ledger(min_retention_days=args.min_retention_days)
            if args.as_json:
                print(json.dumps(dataclasses.asdict(ver), indent=2))
            else:
                status = "VALID" if ver.valid else "TAMPERED / NON-COMPLIANT"
                print(
                    f"Ledger Status: {status} "
                    f"({ver.verified_entries}/{ver.total_entries} verified, "
                    f"retention_compliant={ver.retention_compliant})"
                )
                for err in ver.errors:
                    print(f"  - {err}")
            return 0 if ver.valid else 2

        if args.command == "benchmark":
            summary = run_benchmark(
                iterations=args.iterations,
                reports_dir=Path(args.reports_dir),
            )
            if args.as_json:
                print(json.dumps(summary, indent=2))
            else:
                acc = summary["accuracy"]
                thr = summary["throughput"]
                worm = summary["worm_audit"]
                print(
                    f"Accuracy: P={acc['micro_precision']:.4f} R={acc['micro_recall']:.4f} "
                    f"F1={acc['micro_f1']:.4f} (TP={acc['total_tp']} FP={acc['total_fp']} FN={acc['total_fn']})"
                )
                print(
                    f"Throughput: scrub={thr['scrub_docs_per_sec']:,.1f} docs/s "
                    f"(p50={thr['scrub_p50_ms']:.3f}ms, p99={thr['scrub_p99_ms']:.3f}ms) | "
                    f"rehydrate={thr['rehydrate_docs_per_sec']:,.1f} docs/s"
                )
                print(
                    f"WORM Audit: valid={worm['valid']} "
                    f"entries={worm['verified_entries']}/{worm['total_entries']} "
                    f"zero_raw_pii={worm['zero_raw_pii_verified']}"
                )
                print(f"Reports written to: {Path(args.reports_dir).resolve()}")
            return 0

    except (PrivacyVaultError, ValueError, FileNotFoundError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
