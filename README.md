# id-privacy-vault

**Reversible Indonesian PII Tokenization Engine, Per-Route Privacy Scrubber & Tamper-Evident WORM Audit Ledger.**

`id-privacy-vault` is a production-grade Python privacy boundary for AI/LLM gateways, customer-support copilots, and regulated enterprise pipelines processing Indonesian personal data. It pairs structurally validated Indonesian PII recognizers with AES-256-GCM AAD-bound reversible tokenization, per-route privacy policies, and a zero-raw-PII Ed25519 hash-chained Write-Once-Read-Many (WORM) audit ledger.

---

## The Problem

Deploying LLMs on Indonesian customer-service tickets, KYC documents, billing transcripts, and enterprise workflows breaks quickly when teams rely on generic regex scrubbers:

1. **Irreversible masking destroys multi-turn LLM coherence.** Replacing every NIK, phone number, or bank account with `[REDACTED]` strips entity coreference—the LLM can no longer tell whether the applicant's NIK matches the account holder across turns, correlate tool-call parameters, or produce actionable drafts for downstream operators.
2. **Loose regexes silently corrupt business records.** Naive `\d{16}` rules mangle ERP invoice numbers, order IDs, and shipment references; naive `08\d+` rules redact toll-free (`0800`/`0804`) and landline (`021`) numbers; naive street-keyword rules shred figurative Indonesian prose (*"jalan keluar"*, *"jalan tengah agar blok A2 tidak terhambat"*).
3. **Raw prompt logging creates a compliance trap.** Persisting raw LLM prompts and completions violates Indonesian personal data protection obligations (UU PDP) and turns observability storage into a high-value PII honeypot—yet deleting logs altogether violates mandatory 12-month (`>=365`-day) non-repudiable audit retention requirements.

---

## The Solution

`id-privacy-vault` sits directly in front of your LLM gateway (in-process or as a sidecar HTTP service) and resolves all three failure modes simultaneously:

- **Structural Indonesian PII Validation (Zero Loose Regex Guesswork)**
  - **NIK (Nomor Induk Kependudukan)**: 16-digit validator enforcing all 38 real Kemendagri province codes (`11`–`96`, including Pemekaran Papua `93`–`96`), non-zero regency/district/sequence codes, calendar DOB (`DDMMYY`) validation with the **female `+40` day offset rule** (`41`–`71`), and leap-year Feb-29 checks.
  - **NPWP**: supports legacy 15-digit formatted (`XX.XXX.XXX.X-XXX.XXX`), context-anchored 15-digit unformatted, unified 16-digit NIK-NPWP, and corporate `0`-padded NPWP16 (PMK 112/2022) with competing-label disambiguation so adjacent NIKs are never misclassified.
  - **Indonesian MSISDN / Mobile Phone**: validates `+62`, `62`, and `08` formats against authentic Indonesian cellular operator numbering prefixes (`0811`–`0899`) and subscriber lengths (`10`–`13` local digits), rejecting toll-free (`0800`/`0804`), PSTN landlines (`021`/`022`/`031`), alphanumeric references (`TRX0812...`), and degenerate repeated digits.
  - **Indonesian Street Addresses**: structured recognizer for `Jl.`/`Jln.`/`Jalan`, `Gg.`/`Gang`, `Komp.`, `Perum.`, and `Kav.`—handling Indonesian street honorifics (`Jl. H.R. Rasuna Said`, `Jl. Prof. Dr. Satrio`, `Jl. Ir. H. Juanda`), `No.`/`Blok`, `RT/RW`, `Kel.`/`Kec.`, Indonesian cities/kabupaten, and 5-digit postal codes (`10000`–`99999`) while rejecting figurative prose.
  - **Financial & Travel PII**: ISO/IEC 7812 **Luhn-validated Payment Cards** (Visa, Mastercard, Amex, JCB, Discover, GPN) with NIK non-collision logic, context-aware **Indonesian Bank Accounts** (major banks with per-bank digit-length validation and formatted account support, keeping bank names readable), RFC-style **Email**, and context-anchored **Passport** numbers.
- **Session-Coherent AES-256-GCM AAD-Bound Reversible Tokenization**
  - Deterministic tenant+session-scoped tokens (`<TOK:NIK:a1b2c3d4>`) derived via `HKDF-SHA256` + `HMAC-SHA256` preserve multi-turn coreference for the LLM without exposing raw PII.
  - Every vault ciphertext is authenticated with `AES-256-GCM` bound to Additional Authenticated Data (`tenant_id | session_id | entity_type | token`) and strict UTC TTL expiration.
  - Cross-tenant, cross-session, and expired rehydration attempts are deterministically rejected (`HTTP 403` / `HTTP 410`) and logged as denied security events.
- **Per-Route Privacy Policies**
  - `strict-regulated`: `900s` TTL reversible tokenization for identity/contact/bank fields; permanent redaction for payment cards.
  - `enterprise-standard`: `3600s` TTL reversible tokenization for Indonesian PII; last-4 masking for payment cards (`****-****-****-6467`).
  - `analytics-anon`: irreversible redaction/masking with rehydration strictly prohibited (`HTTP 403`).
- **Zero-Raw-PII Ed25519 Hash-Chained WORM Audit Ledger**
  - Append-only JSONL ledger chaining `prev_hash` -> `entry_hash` (`SHA-256`) with an `Ed25519` digital signature on every entry.
  - Guaranteed **zero raw PII** in audit records and API metadata—only SHA-256 input/output digests, entity counts, and opaque token IDs are stored.
  - Enforces configurable retention-window compliance (default `365` days / 12 months) and pinpoints exact tampered or deleted line numbers during verification.

---

## Real-World Production Integration

### 1. Drop-In FastAPI / LiteLLM Pre-Call & Post-Call Middleware

Intercept outbound prompts before they reach any upstream LLM provider, and rehydrate the LLM response strictly for the authorized `(tenant_id, session_id)` on the way back:

```python
import httpx
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel

VAULT_URL = "http://privacy-vault:8000"
app = FastAPI(title="Enterprise LLM Privacy Gateway")


class ChatRequest(BaseModel):
    prompt: str
    route_name: str = "enterprise-standard"


async def call_upstream_llm(scrubbed_prompt: str) -> str:
    """Replace with litellm.acompletion(...) or your internal LLM router."""
    return f"Ringkasan verifikasi untuk {scrubbed_prompt}"


@app.post("/v1/chat")
async def protected_chat(
    body: ChatRequest,
    x_tenant_id: str = Header(...),
    x_session_id: str = Header(...),
) -> dict[str, object]:
    async with httpx.AsyncClient(base_url=VAULT_URL, timeout=5.0) as vault:
        # 1. Pre-call hook: scrub & tokenize raw Indonesian PII before LLM egress
        scrub_resp = await vault.post(
            "/v1/scrub",
            json={
                "text": body.prompt,
                "tenant_id": x_tenant_id,
                "session_id": x_session_id,
                "route_name": body.route_name,
            },
        )
        scrub_resp.raise_for_status()
        scrubbed = scrub_resp.json()

        # 2. Upstream LLM sees only session-coherent opaque tokens (<TOK:NIK:...>)
        llm_output = await call_upstream_llm(scrubbed["scrubbed_text"])

        # 3. Post-call hook: rehydrate tokens strictly for the authorized caller
        rehyd_resp = await vault.post(
            "/v1/rehydrate",
            json={
                "text": llm_output,
                "tenant_id": x_tenant_id,
                "session_id": x_session_id,
                "route_name": body.route_name,
                "strict": False,
            },
        )
        if rehyd_resp.status_code in (403, 410):
            raise HTTPException(status_code=rehyd_resp.status_code, detail=rehyd_resp.json()["detail"])
        rehyd_resp.raise_for_status()
        rehydrated = rehyd_resp.json()

    return {
        "reply": rehydrated["rehydrated_text"],
        "entity_counts": scrubbed["entity_counts"],
        "audit_entry_hash": rehydrated["audit_entry_hash"],
    }
```

> **LiteLLM Proxy Custom Guardrail Hook:** The exact same `POST /v1/scrub` and `POST /v1/rehydrate` calls drop directly into a LiteLLM `CustomGuardrail` (`async_pre_call_hook` -> scrub `messages[*].content`, `async_post_call_success_hook` -> rehydrate `choices[0].message.content`) using `user_api_key_team_id` as `tenant_id` and `litellm_call_id` or conversation ID as `session_id`.

### 2. Drop-In Docker & Internal Reverse-Proxy Deployment

Run `id-privacy-vault` as a hardened private-network sidecar behind NGINX or an internal Kubernetes Ingress with persistent volume storage for the WORM ledger and keys:

```yaml
# docker-compose.yml
services:
  privacy-vault:
    image: python:3.13-slim
    working_dir: /app
    volumes:
      - ./:/app:ro
      - vault-state:/var/lib/id-privacy-vault
    environment:
      ID_PRIVACY_VAULT_LEDGER_PATH: /var/lib/id-privacy-vault/worm_audit_ledger.jsonl
    command: >
      sh -c "pip install --no-cache-dir . &&
             uvicorn id_privacy_vault.interfaces.http.app:app
             --host 0.0.0.0 --port 8000 --workers 2"
    expose:
      - "8000"
    networks:
      - llm-internal

  gateway-proxy:
    image: nginx:1.27-alpine
    ports:
      - "127.0.0.1:8443:8080"
    depends_on:
      - privacy-vault
    networks:
      - llm-internal
    # Route internal /v1/scrub, /v1/rehydrate, /v1/ledger/verify -> http://privacy-vault:8000
    # with mTLS / bearer-token auth enforced at the reverse proxy layer.

volumes:
  vault-state:

networks:
  llm-internal:
    internal: true
```

---

## Clean Architecture

The codebase enforces strict Clean Architecture boundaries verified automatically via AST static import tests ([tests/test_architecture_boundaries.py](tests/test_architecture_boundaries.py)):

```mermaid
flowchart TD
    I["Interfaces Layer\nFastAPI (/v1/scrub, /v1/rehydrate, /v1/ledger/verify)\nCLI (scrub, rehydrate, verify-ledger, benchmark)"]
    A["Application Layer\nScrubAndTokenizeUseCase | RehydrateOutputUseCase | AuditLedgerUseCase"]
    D["Domain Layer (Pure Python — Zero Framework/IO Imports)\nPiiEntity | RoutePolicy | ScrubResult | AuditEvent | Ports | Exceptions"]
    INF["Infrastructure Layer\nIndonesian Recognizers | AesGcmTokenVault | WormJsonlAuditLedger | PolicyRepo | EvalCorpus"]

    I --> A
    A --> D
    INF -. implements .-> D
    I --> INF
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/PRIVACY_AND_RETENTION.md](docs/PRIVACY_AND_RETENTION.md) for detailed design and compliance documentation.

---

## Verified Benchmark & Accuracy Metrics

Measured locally on Python `3.13.14` (`Windows-11`) via `python -m id_privacy_vault.interfaces.cli benchmark --iterations 1000 --reports-dir reports` (full reports in [reports/privacy_benchmark.md](reports/privacy_benchmark.md) and [reports/sample_worm_ledger_audit.json](reports/sample_worm_ledger_audit.json)):

### Recognizer Accuracy (29 Documents: 152 Positive Indonesian PII Entities + 80 Adversarial Hard Negatives = 232 Cases)

The evaluation corpus ([src/id_privacy_vault/infrastructure/evaluation_corpus.py](src/id_privacy_vault/infrastructure/evaluation_corpus.py)) covers male and female (`+40` DOB) NIKs across diverse Kemendagri provinces (including leap-year Feb-29 and Mastercard/GPN prefix non-collision), legacy 15-digit & PMK 112/2022 16-digit NPWPs, all Indonesian cellular operator prefix ranges in `+62`/`62`/`08` formats, structured addresses with street honorifics, Luhn-validated payment cards across 6 networks, major Indonesian bank accounts (plain & formatted), enterprise/gov emails, and passports—alongside **80 adversarial hard negatives** (invalid province codes, Feb-30 / Apr-31 / non-leap Feb-29 DOBs, random 15/16-digit invoice & order IDs, toll-free `0800`/`0804` & PSTN `021` numbers, figurative Indonesian prose mentioning *"jalan"* / *"blok"*, invalid Luhn cards, bank digit-length mismatches, and alphanumeric SKUs).

| Entity Type | TP | FP | FN | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `NIK` | 25 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `NPWP` | 19 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `MSISDN` | 31 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `ID_ADDRESS` | 16 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `PAYMENT_CARD` | 14 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `BANK_ACCOUNT` | 18 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `EMAIL` | 17 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| `PASSPORT` | 12 | 0 | 0 | 1.0000 | 1.0000 | 1.0000 |
| **Overall (Micro)** | **152** | **0** | **0** | **1.0000** | **1.0000** | **1.0000** |

- **Hard-Negative Rejection Rate:** `100.00%` (`0` false positives across `80` adversarial traps)

### Throughput & Latency (1,000 Multi-Entity Prompts, 245 chars each)

| Operation | Throughput (docs/sec) | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Scrub + AES-256-GCM Tokenize | **2,610.2** | 0.4295 | 0.6439 | 0.8077 |
| Authenticated Rehydrate | **18,112.5** | 0.0622 | 0.0982 | 0.1438 |

- **Character scrubbing throughput**: `639,501.3` chars/sec
- **WORM ledger verification**: `4/4` entries verified (`valid=True`, `retention_compliant=True`, `zero_raw_pii_verified=True`, cross-tenant access blocked & logged)
- **Automated tests**: `29/29` passing via `python -m pytest -v`

---

## Quickstart

### Installation

```bash
pip install -e ".[dev]"
```

### Python Library Usage

```python
from pathlib import Path
from id_privacy_vault.application import (
    AuditLedgerUseCase,
    RehydrateOutputUseCase,
    ScrubAndTokenizeUseCase,
)
from id_privacy_vault.infrastructure import (
    AesGcmTokenVault,
    InMemoryPolicyRepository,
    WormJsonlAuditLedger,
    build_default_recognizers,
)

vault = AesGcmTokenVault()
ledger = WormJsonlAuditLedger(ledger_path=Path(".vault/audit_ledger.jsonl"))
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

scrubbed = scrub_uc.execute(
    text="NIK 3174055206950004, NPWP 01.234.567.8-012.000, HP +62 812-3456-7890",
    tenant_id="tenant-a",
    session_id="sess-001",
    route_name="enterprise-standard",
)
print(scrubbed.scrubbed_text)
# -> NIK <TOK:NIK:...>, NPWP <TOK:NPWP:...>, HP <TOK:MSISDN:...>

restored = rehydrate_uc.execute(
    text=scrubbed.scrubbed_text,
    tenant_id="tenant-a",
    session_id="sess-001",
    route_name="enterprise-standard",
)
print(restored.rehydrated_text)
# -> NIK 3174055206950004, NPWP 01.234.567.8-012.000, HP +62 812-3456-7890

verification = audit_uc.verify_ledger(min_retention_days=365)
assert verification.valid
```

---

## HTTP Microservice API

Start the FastAPI service:

```bash
uvicorn id_privacy_vault.interfaces.http.app:app --host 0.0.0.0 --port 8000
```

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/health` | `GET` | Service status, active routes, token count, and ledger entry count |
| `/v1/scrub` | `POST` | Scrub & tokenize text according to `route_name` (`strict-regulated`, `enterprise-standard`, `analytics-anon`) |
| `/v1/rehydrate` | `POST` | Rehydrate tokens for matching `tenant_id` + `session_id` + unexpired TTL (`403` cross-tenant / disallowed route, `410` expired, `404` missing) |
| `/v1/ledger/verify` | `GET` | Cryptographically verify WORM hash chain, Ed25519 signatures, and `min_retention_days` compliance |

Example request:

```bash
curl -X POST http://localhost:8000/v1/scrub \
  -H "Content-Type: application/json" \
  -d '{
    "text": "Pemohon NIK 3174051508900001 kontak +62 812-3456-7890",
    "tenant_id": "tenant-alpha",
    "session_id": "sess-42",
    "route_name": "strict-regulated"
  }'
```

---

## CLI Usage

```bash
# Scrub & tokenize text
id-privacy-vault scrub \
  --text "NIK 3174055206950004, BCA 1234567890, +62 812-3456-7890" \
  --tenant tenant-a --session sess-1 --route enterprise-standard --json

# Rehydrate tokens (same tenant & session)
id-privacy-vault rehydrate \
  --text "Verifikasi <TOK:NIK:a1b2c3d4> berhasil." \
  --tenant tenant-a --session sess-1

# Verify WORM audit ledger chain & Ed25519 signatures
id-privacy-vault verify-ledger --min-retention-days 365 --json

# Run accuracy + throughput + WORM audit benchmark
id-privacy-vault benchmark --iterations 1000 --reports-dir reports
```

---

## Testing & Verification

```bash
python -m pytest -v
```

---

## Security & License

- Cryptographic threat model and key management guidance: [SECURITY.md](SECURITY.md)
- Licensed under the [MIT License](LICENSE)
