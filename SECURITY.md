# Security Policy

## Cryptographic Design & Threat Model

`id-privacy-vault` is engineered as a defense-in-depth privacy boundary between application workloads and external or internal AI/LLM services:

1. **Authenticated Reversible Tokenization (AES-256-GCM + HKDF-SHA256)**
   - Separate 256-bit subkeys are derived via HKDF-SHA256 for AES-256-GCM encryption and HMAC-SHA256 token ID generation.
   - Each token record binds `(tenant_id | session_id | entity_type | token)` as Additional Authenticated Data (AAD), ensuring ciphertext cannot be replayed across tenants, sessions, or entity classes.
   - Every token carries a strict UTC TTL; expired tokens are rejected with `TokenExpiredError` (HTTP `410 Gone`).

2. **Zero-Raw-PII Observability & WORM Audit Ledger**
   - `ScrubResult`, `RehydrateResult`, and `AuditEvent` never serialize raw PII values.
   - Audit records store SHA-256 digests of input/output payloads, entity counts, and opaque token identifiers only.
   - The append-only JSONL ledger chains every record via `prev_hash` -> `entry_hash` (SHA-256 over canonical JSON) and signs each `entry_hash` with an Ed25519 private key.

3. **Key Management Recommendations for Production**
   - Store the 256-bit vault master key and Ed25519 signing key in an HSM, KMS, or secrets manager (never commit `.pem` or `.key` files to source control).
   - Rotate vault master keys on a scheduled cadence aligned with maximum token TTL.
   - Replicate the WORM JSONL audit ledger to immutable object storage (e.g., S3 Object Lock / WORM storage) and run periodic external verification using only the Ed25519 public key.

## Reporting a Vulnerability

If you discover a security vulnerability, please report it privately via the repository's Security Advisories tab rather than opening a public issue. Include reproduction steps, affected version, and expected impact.
