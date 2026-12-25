"""Cryptographic reversible token vault backed by AES-256-GCM and HMAC-SHA256.

Security properties:
- HKDF-SHA256 key separation between AES-256-GCM encryption and HMAC-SHA256 token IDs.
- Deterministic tenant+session-scoped token IDs (<TOK:ENTITY:a1b2c3d4>) so LLM reasoning
  remains coherent when the same entity repeats across turns in one session.
- Authenticated encryption with AAD binding (tenant_id | session_id | entity_type | token).
- Strict cross-tenant, cross-session, and TTL expiration enforcement on detokenization.
- Optional disk persistence storing ONLY authenticated ciphertexts (zero raw PII on disk).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from id_privacy_vault.domain.entities import EntityType
from id_privacy_vault.domain.exceptions import (
    CrossTenantAccessError,
    TokenExpiredError,
    TokenNotFoundError,
)
from id_privacy_vault.domain.ports import TokenVaultPort


def _utc_now(now_utc: datetime | None = None) -> datetime:
    if now_utc is None:
        return datetime.now(timezone.utc)
    if now_utc.tzinfo is None:
        return now_utc.replace(tzinfo=timezone.utc)
    return now_utc.astimezone(timezone.utc)


def _derive_subkey(master_key: bytes, info: bytes) -> bytes:
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=info,
    )
    return hkdf.derive(master_key)


@dataclass
class _EncryptedRecord:
    token: str
    tenant_id: str
    session_id: str
    entity_type: EntityType
    nonce: bytes
    ciphertext: bytes
    created_at_utc: datetime
    expires_at_utc: datetime

    def to_dict(self) -> dict[str, str]:
        return {
            "token": self.token,
            "tenant_id": self.tenant_id,
            "session_id": self.session_id,
            "entity_type": self.entity_type.value,
            "nonce_b64": base64.b64encode(self.nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(self.ciphertext).decode("ascii"),
            "created_at_utc": self.created_at_utc.isoformat(),
            "expires_at_utc": self.expires_at_utc.isoformat(),
        }

    @classmethod
    def from_dict(cls, raw: dict[str, str]) -> "_EncryptedRecord":
        return cls(
            token=raw["token"],
            tenant_id=raw["tenant_id"],
            session_id=raw["session_id"],
            entity_type=EntityType(raw["entity_type"]),
            nonce=base64.b64decode(raw["nonce_b64"]),
            ciphertext=base64.b64decode(raw["ciphertext_b64"]),
            created_at_utc=datetime.fromisoformat(raw["created_at_utc"]),
            expires_at_utc=datetime.fromisoformat(raw["expires_at_utc"]),
        )


class AesGcmTokenVault(TokenVaultPort):
    """Thread-safe AES-256-GCM reversible token vault with tenant/session isolation and TTL."""

    def __init__(
        self,
        master_key: bytes | None = None,
        vault_path: Path | None = None,
        key_path: Path | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._vault_path = Path(vault_path) if vault_path is not None else None
        self._key_path = Path(key_path) if key_path is not None else None

        resolved_key = self._resolve_master_key(master_key)
        if len(resolved_key) != 32:
            raise ValueError("master_key must be exactly 32 bytes (256 bits).")

        self._enc_key = _derive_subkey(resolved_key, b"id-privacy-vault:aes-256-gcm:v1")
        self._hmac_key = _derive_subkey(resolved_key, b"id-privacy-vault:hmac-token-id:v1")
        self._aesgcm = AESGCM(self._enc_key)
        self._records: dict[str, _EncryptedRecord] = {}

        if self._vault_path is not None and self._vault_path.exists():
            self._load_from_disk()

    def _resolve_master_key(self, master_key: bytes | None) -> bytes:
        if master_key is not None:
            return master_key
        if self._key_path is not None:
            if self._key_path.exists():
                return base64.b64decode(self._key_path.read_text(encoding="utf-8").strip())
            generated = os.urandom(32)
            self._key_path.parent.mkdir(parents=True, exist_ok=True)
            self._key_path.write_text(
                base64.b64encode(generated).decode("ascii"),
                encoding="utf-8",
            )
            return generated
        return os.urandom(32)

    @staticmethod
    def _build_aad(
        tenant_id: str, session_id: str, entity_type: EntityType, token: str
    ) -> bytes:
        return f"{tenant_id}|{session_id}|{entity_type.value}|{token}".encode("utf-8")

    def _derive_token_id(
        self,
        tenant_id: str,
        session_id: str,
        entity_type: EntityType,
        plaintext: str,
        hex_len: int = 8,
    ) -> str:
        msg = f"{tenant_id}|{session_id}|{entity_type.value}|{plaintext}".encode("utf-8")
        digest = hmac.new(self._hmac_key, msg, hashlib.sha256).hexdigest()
        return f"<TOK:{entity_type.value}:{digest[:hex_len]}>"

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
        now = _utc_now(now_utc)
        expires = now + timedelta(seconds=max(0, ttl_seconds))

        with self._lock:
            token = self._derive_token_id(tenant_id, session_id, entity_type, plaintext, 8)
            existing = self._records.get(token)

            if existing is not None:
                if (
                    existing.tenant_id == tenant_id
                    and existing.session_id == session_id
                    and existing.entity_type == entity_type
                ):
                    try:
                        aad = self._build_aad(tenant_id, session_id, entity_type, token)
                        decrypted = self._aesgcm.decrypt(
                            existing.nonce, existing.ciphertext, aad
                        ).decode("utf-8")
                    except InvalidTag:
                        decrypted = None

                    if decrypted == plaintext:
                        if expires > existing.expires_at_utc:
                            existing.expires_at_utc = expires
                            self._persist_to_disk()
                        return token

                # Avoid any silent overwrite on an unlikely 32-bit prefix collision
                token = self._derive_token_id(tenant_id, session_id, entity_type, plaintext, 12)

            nonce = os.urandom(12)
            aad = self._build_aad(tenant_id, session_id, entity_type, token)
            ciphertext = self._aesgcm.encrypt(nonce, plaintext.encode("utf-8"), aad)

            self._records[token] = _EncryptedRecord(
                token=token,
                tenant_id=tenant_id,
                session_id=session_id,
                entity_type=entity_type,
                nonce=nonce,
                ciphertext=ciphertext,
                created_at_utc=now,
                expires_at_utc=expires,
            )
            self._persist_to_disk()
            return token

    def detokenize(
        self,
        *,
        tenant_id: str,
        session_id: str,
        token: str,
        now_utc: datetime | None = None,
    ) -> str:
        now = _utc_now(now_utc)

        with self._lock:
            record = self._records.get(token)

        if record is None:
            raise TokenNotFoundError(f"Token '{token}' was not found in the vault.")

        if record.tenant_id != tenant_id or record.session_id != session_id:
            raise CrossTenantAccessError(
                f"Detokenization rejected for token '{token}': tenant or session mismatch."
            )

        if now >= record.expires_at_utc:
            raise TokenExpiredError(
                f"Token '{token}' expired at {record.expires_at_utc.isoformat()}."
            )

        aad = self._build_aad(tenant_id, session_id, record.entity_type, token)
        try:
            plaintext = self._aesgcm.decrypt(record.nonce, record.ciphertext, aad)
        except InvalidTag as exc:
            raise CrossTenantAccessError(
                f"Authenticated decryption failed for token '{token}'."
            ) from exc

        return plaintext.decode("utf-8")

    def purge_expired(self, now_utc: datetime | None = None) -> int:
        now = _utc_now(now_utc)
        with self._lock:
            expired_keys = [
                tok for tok, rec in self._records.items() if now >= rec.expires_at_utc
            ]
            for tok in expired_keys:
                del self._records[tok]
            if expired_keys:
                self._persist_to_disk()
            return len(expired_keys)

    def count_active(self) -> int:
        with self._lock:
            return len(self._records)

    def _load_from_disk(self) -> None:
        if self._vault_path is None or not self._vault_path.exists():
            return
        raw_text = self._vault_path.read_text(encoding="utf-8").strip()
        if not raw_text:
            return
        data = json.loads(raw_text)
        for item in data.get("records", []):
            rec = _EncryptedRecord.from_dict(item)
            self._records[rec.token] = rec

    def _persist_to_disk(self) -> None:
        if self._vault_path is None:
            return
        self._vault_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 1,
            "cipher": "AES-256-GCM",
            "records": [rec.to_dict() for rec in self._records.values()],
        }
        tmp_path = self._vault_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        tmp_path.replace(self._vault_path)
