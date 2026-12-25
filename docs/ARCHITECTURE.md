# Architecture Guide

`id-privacy-vault` follows **Clean Architecture (Hexagonal / Ports & Adapters)** with strict compile-time/AST-verified dependency boundaries.

## Layer Overview

```
+-------------------------------------------------------------------+
|                          Interfaces                               |
|   FastAPI Microservice (/v1/scrub, /v1/rehydrate, /v1/ledger/...) |
|   CLI (scrub, rehydrate, verify-ledger, benchmark)                |
+---------------------------------+---------------------------------+
                                  |
                                  v
+-------------------------------------------------------------------+
|                          Application                              |
|   ScrubAndTokenizeUseCase   RehydrateOutputUseCase                |
|   AuditLedgerUseCase        mask_entity_value                     |
+---------------------------------+---------------------------------+
                                  | depends strictly on Ports
                                  v
+-------------------------------------------------------------------+
|                            Domain                                 |
|   PiiEntity, EntityType, RoutePolicy, ScrubResult, AuditEvent,    |
|   LedgerEntry, LedgerVerificationResult, Domain Exceptions, Ports |
|   (ZERO framework, cryptography, or I/O imports — AST-verified)   |
+---------------------------------+---------------------------------+
                                  ^ implemented by
                                  |
+-------------------------------------------------------------------+
|                         Infrastructure                            |
|   Indonesian Recognizers (NIK, NPWP, MSISDN, Address, Card, Bank) |
|   AesGcmTokenVault (AES-256-GCM + HKDF + HMAC-SHA256 + TTL)       |
|   WormJsonlAuditLedger (SHA-256 Hash Chain + Ed25519 Signatures)  |
|   InMemoryPolicyRepository                                        |
+-------------------------------------------------------------------+
```

## Request Lifecycle

### 1. Scrub & Tokenize (`ScrubAndTokenizeUseCase`)
1. Resolves `RoutePolicy` (`strict-regulated`, `enterprise-standard`, or `analytics-anon`).
2. Executes all registered `EntityRecognizerPort` detectors against the prompt/document.
3. Resolves overlapping entity spans deterministically using `(confidence, entity_priority, span_length, start_offset)`.
4. Applies the per-entity action from `RoutePolicy`:
   - `TOKENIZE`: encrypts plaintext with AES-256-GCM and issues a deterministic session-coherent token `<TOK:TYPE:hex8>`.
   - `MASK`: applies irreversible partial masking (e.g., last-4 payment card digits).
   - `REDACT`: replaces span with `[REDACTED:TYPE]`.
5. Appends a zero-raw-PII `AuditEvent` (containing SHA-256 digests and counts only) to the WORM audit ledger.

### 2. Controlled Rehydration (`RehydrateOutputUseCase`)
1. Validates `RoutePolicy.allow_rehydration` if a route is specified.
2. Scans model output for `<TOK:TYPE:hex>` tokens.
3. Decrypts each token through `TokenVaultPort.detokenize(...)`, enforcing:
   - Exact `tenant_id` match
   - Exact `session_id` match
   - Unexpired UTC TTL
   - AES-GCM AAD tag verification
4. Any cross-tenant, cross-session, or expired access attempt is **rejected** and logged as a `REHYDRATE_DENIED` entry in the WORM audit ledger.

### 3. WORM Audit Verification (`AuditLedgerUseCase`)
1. Walks the JSONL ledger line-by-line (1-indexed).
2. Verifies sequence continuity (`seq == line_number`), `prev_hash` chaining, canonical SHA-256 `entry_hash` recomputation, Ed25519 signature authenticity, and mandatory retention window (`retention_days >= 365`).
3. Reports exact `broken_lines` and error diagnostics if any byte was modified or any row was deleted or inserted.
