"""Tamper-evident Write-Once-Read-Many (WORM) hash-chained + Ed25519-signed JSONL ledger."""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import os
import threading
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from id_privacy_vault.domain.entities import (
    AuditEvent,
    LedgerEntry,
    LedgerVerificationResult,
)
from id_privacy_vault.domain.ports import AuditLedgerPort

GENESIS_HASH = "0" * 64


def _canonical_entry_hash(
    *,
    seq: int,
    event_dict: dict[str, Any],
    prev_hash: str,
    public_key_id: str,
) -> str:
    payload = {
        "seq": seq,
        "event": event_dict,
        "prev_hash": prev_hash,
        "public_key_id": public_key_id,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _event_to_dict(event: AuditEvent) -> dict[str, Any]:
    raw = dataclasses.asdict(event)
    raw["tokens_touched"] = list(event.tokens_touched)
    return raw


def _dict_to_event(raw: dict[str, Any]) -> AuditEvent:
    return AuditEvent(
        event_id=raw["event_id"],
        timestamp_utc=raw["timestamp_utc"],
        event_type=raw["event_type"],
        tenant_id=raw["tenant_id"],
        session_id=raw["session_id"],
        route_name=raw["route_name"],
        entity_counts=dict(raw.get("entity_counts", {})),
        tokens_touched=tuple(raw.get("tokens_touched", ())),
        input_sha256=raw["input_sha256"],
        output_sha256=raw["output_sha256"],
        retention_days=int(raw["retention_days"]),
        retention_expires_utc=raw["retention_expires_utc"],
        status=raw.get("status", "OK"),
        reason=raw.get("reason", ""),
    )


def _public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    raw_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw_bytes).hexdigest()[:16]


class WormJsonlAuditLedger(AuditLedgerPort):
    """Persistent append-only JSONL ledger with SHA-256 hash chaining and Ed25519 signatures."""

    def __init__(
        self,
        ledger_path: Path,
        private_key: Ed25519PrivateKey | None = None,
        public_key: Ed25519PublicKey | None = None,
        key_path: Path | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._ledger_path = Path(ledger_path)
        self._key_path = Path(key_path) if key_path is not None else None

        self._private_key, self._public_key = self._resolve_keys(private_key, public_key)
        self._public_key_id = _public_key_fingerprint(self._public_key)

    @property
    def ledger_path(self) -> Path:
        return self._ledger_path

    @property
    def public_key_id(self) -> str:
        return self._public_key_id

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self._public_key

    def _resolve_keys(
        self,
        private_key: Ed25519PrivateKey | None,
        public_key: Ed25519PublicKey | None,
    ) -> tuple[Ed25519PrivateKey | None, Ed25519PublicKey]:
        if private_key is not None:
            return private_key, private_key.public_key()

        if self._key_path is not None:
            if self._key_path.exists():
                loaded = serialization.load_pem_private_key(
                    self._key_path.read_bytes(), password=None
                )
                if not isinstance(loaded, Ed25519PrivateKey):
                    raise TypeError("Key file must contain an Ed25519 private key.")
                return loaded, loaded.public_key()

            generated = Ed25519PrivateKey.generate()
            self._key_path.parent.mkdir(parents=True, exist_ok=True)
            self._key_path.write_bytes(
                generated.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
            pub_path = self._key_path.with_suffix(".pub.pem")
            pub_path.write_bytes(
                generated.public_key().public_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            )
            return generated, generated.public_key()

        if public_key is not None:
            # Read/verify-only mode when only public key is provided
            return None, public_key

        generated = Ed25519PrivateKey.generate()
        return generated, generated.public_key()

    def _current_tail(self) -> tuple[int, str]:
        if not self._ledger_path.exists():
            return 0, GENESIS_HASH
        last_line = ""
        count = 0
        with self._ledger_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if stripped:
                    count += 1
                    last_line = stripped
        if count == 0:
            return 0, GENESIS_HASH
        parsed = json.loads(last_line)
        return int(parsed["seq"]), str(parsed["entry_hash"])

    def append(self, event: AuditEvent) -> LedgerEntry:
        if self._private_key is None:
            raise RuntimeError("Cannot append to WORM ledger without a signing private key.")

        with self._lock:
            last_seq, prev_hash = self._current_tail()
            seq = last_seq + 1
            event_dict = _event_to_dict(event)
            entry_hash = _canonical_entry_hash(
                seq=seq,
                event_dict=event_dict,
                prev_hash=prev_hash,
                public_key_id=self._public_key_id,
            )
            sig = self._private_key.sign(entry_hash.encode("ascii"))
            signature_b64 = base64.b64encode(sig).decode("ascii")

            record = {
                "seq": seq,
                "event": event_dict,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
                "signature_b64": signature_b64,
                "public_key_id": self._public_key_id,
            }

            self._ledger_path.parent.mkdir(parents=True, exist_ok=True)
            with self._ledger_path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n")
                handle.flush()
                os.fsync(handle.fileno())

            return LedgerEntry(
                seq=seq,
                event=event,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
                signature_b64=signature_b64,
                public_key_id=self._public_key_id,
            )

    def read_entries(self) -> list[LedgerEntry]:
        if not self._ledger_path.exists():
            return []
        entries: list[LedgerEntry] = []
        with self._ledger_path.open("r", encoding="utf-8") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                rec = json.loads(stripped)
                entries.append(
                    LedgerEntry(
                        seq=int(rec["seq"]),
                        event=_dict_to_event(rec["event"]),
                        prev_hash=rec["prev_hash"],
                        entry_hash=rec["entry_hash"],
                        signature_b64=rec["signature_b64"],
                        public_key_id=rec["public_key_id"],
                    )
                )
        return entries

    def verify(self, min_retention_days: int = 365) -> LedgerVerificationResult:
        if not self._ledger_path.exists():
            return LedgerVerificationResult(
                valid=True,
                total_entries=0,
                verified_entries=0,
                broken_lines=(),
                errors=(),
                retention_compliant=True,
                min_retention_days=min_retention_days,
                head_hash=GENESIS_HASH,
            )

        total = 0
        verified = 0
        broken_lines: list[int] = []
        errors: list[str] = []
        retention_compliant = True
        expected_prev_hash = GENESIS_HASH
        head_hash = GENESIS_HASH

        with self._ledger_path.open("r", encoding="utf-8") as handle:
            for line_no, raw_line in enumerate(handle, start=1):
                stripped = raw_line.strip()
                if not stripped:
                    continue
                total += 1
                line_ok = True

                try:
                    rec = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    broken_lines.append(line_no)
                    errors.append(f"Line {line_no}: malformed JSON ({exc.msg}).")
                    continue

                required_keys = {
                    "seq",
                    "event",
                    "prev_hash",
                    "entry_hash",
                    "signature_b64",
                    "public_key_id",
                }
                if not required_keys.issubset(rec.keys()):
                    missing = sorted(required_keys - set(rec.keys()))
                    broken_lines.append(line_no)
                    errors.append(f"Line {line_no}: missing required fields {missing}.")
                    continue

                seq = rec["seq"]
                prev_hash = rec["prev_hash"]
                stored_hash = rec["entry_hash"]
                sig_b64 = rec["signature_b64"]
                pub_id = rec["public_key_id"]
                event_dict = rec["event"]

                if seq != total:
                    line_ok = False
                    errors.append(
                        f"Line {line_no}: sequence gap/mismatch (expected seq={total}, found seq={seq})."
                    )

                if prev_hash != expected_prev_hash:
                    line_ok = False
                    errors.append(
                        f"Line {line_no}: prev_hash discontinuity "
                        f"(expected {expected_prev_hash[:12]}..., found {str(prev_hash)[:12]}...)."
                    )

                recomputed_hash = _canonical_entry_hash(
                    seq=seq,
                    event_dict=event_dict,
                    prev_hash=prev_hash,
                    public_key_id=pub_id,
                )
                if recomputed_hash != stored_hash:
                    line_ok = False
                    errors.append(
                        f"Line {line_no}: entry_hash mismatch (payload tampered)."
                    )

                try:
                    sig_bytes = base64.b64decode(sig_b64)
                    self._public_key.verify(sig_bytes, str(stored_hash).encode("ascii"))
                except (ValueError, InvalidSignature):
                    line_ok = False
                    errors.append(f"Line {line_no}: invalid Ed25519 signature.")

                retention_days = int(event_dict.get("retention_days", 0))
                if retention_days < min_retention_days:
                    retention_compliant = False
                    errors.append(
                        f"Line {line_no}: retention_days={retention_days} violates "
                        f"minimum {min_retention_days}-day policy."
                    )

                if line_ok:
                    verified += 1
                else:
                    broken_lines.append(line_no)

                expected_prev_hash = str(stored_hash)
                head_hash = str(stored_hash)

        is_valid = (len(broken_lines) == 0) and retention_compliant
        return LedgerVerificationResult(
            valid=is_valid,
            total_entries=total,
            verified_entries=verified,
            broken_lines=tuple(broken_lines),
            errors=tuple(errors),
            retention_compliant=retention_compliant,
            min_retention_days=min_retention_days,
            head_hash=head_hash,
        )
