# Privacy, Indonesian PII Validation & Audit Retention

## Indonesian PII Validation Rules

To avoid noisy regex false positives on enterprise logs, order IDs, and numeric codes, `id-privacy-vault` implements domain-specific structural validators:

| Entity | Validation Strategy | False-Positive Controls |
| --- | --- | --- |
| **NIK** | 16 digits; real Kemendagri 2-digit province codes (`11`–`96`, all 38 provinces); non-zero regency/district codes; valid calendar DOB (`DDMMYY`) including female `+40` day offset (`41`–`71`) and leap-year February checks; non-zero sequence (`!= 0000`). | Rejects random 16-digit IDs, invalid province codes (e.g. `00`, `99`), impossible dates (e.g. Feb 30), and zero sequences. |
| **NPWP** | Supports legacy 15-digit formatted (`XX.XXX.XXX.X-XXX.XXX`), context-anchored 15-digit unformatted, and unified 16-digit NIK-NPWP / corporate `0`-padded 16-digit NPWP (PMK 112/2022). | Requires formatting or explicit tax context (`NPWP`, `NPWP16`, `wajib pajak`, `DJP`) and non-zero taxpayer prefixes. |
| **MSISDN** | Supports `+62`, `62`, and `08` formats with spaces/hyphens; validates 4-digit Indonesian cellular operator prefixes (`0811`–`0899` national numbering plan) and 10–13 local digits. | Rejects unassigned prefixes (e.g. `0800`, `0844`), degenerate repeated digits (`081200000000`), and arbitrary numeric strings. |
| **ID_ADDRESS** | Anchored on street prefixes (`Jl.`, `Jalan`, `Gg.`, `Komp.`, `Perum.`, `Kav.`) corroborated by `No.`/`Blok`, `RT/RW`, `Kel.`/`Kec.`, Indonesian city/kabupaten names, or 5-digit postal codes (`10000`–`99999`). | Rejects figurative Indonesian prose (e.g. `"Jalan menuju kesuksesan"`). |
| **PAYMENT_CARD** | ISO/IEC 7812 Luhn checksum + known IIN/BIN prefix (Visa, Mastercard, Amex, Discover, JCB, GPN/UnionPay). | Rejects Luhn failures and yields unformatted contiguous valid NIKs without card context to the NIK recognizer. |
| **BANK_ACCOUNT** | Context-anchored on Indonesian bank identifiers (`BCA`, `BRI`, `Mandiri`, `BNI`, `BSI`, `CIMB`, `Permata`, `rekening`, `norek`) with bank-specific digit lengths. | Excludes valid NIKs and Luhn-valid payment cards; leaves bank name readable while scrubbing only the account number. |
| **PASSPORT** | Context-anchored (`paspor`, `passport`, `imigrasi`) `[A-Z]\d{7}` or `[A-Z]{2}\d{6,7}`. | Prevents collisions with warehouse SKUs or invoice codes. |
| **EMAIL** | RFC-aligned local@domain matcher. | Boundary-checked against adjacent identifiers. |

## Per-Route Privacy Policies

| Route Profile | NIK / NPWP / Bank / Passport | MSISDN / Email / Address | Payment Card | Token TTL | Rehydration |
| --- | --- | --- | --- | ---: | --- |
| `strict-regulated` | `tokenize` | `tokenize` | `redact` | 900 s (15 min) | Allowed (tenant+session+TTL) |
| `enterprise-standard` | `tokenize` | `tokenize` | `mask` (last-4) | 3600 s (60 min) | Allowed (tenant+session+TTL) |
| `analytics-anon` | `redact` | `mask` | `redact` | 0 s | **Forbidden (HTTP 403)** |

## WORM Audit Retention Compliance

- Every audit event enforces a configurable minimum retention window (`min_retention_days=365`, i.e., 12 months by default) aligned with enterprise governance and Indonesian personal data protection (UU PDP) auditability requirements.
- Attempting to record an event with a retention period below the configured floor raises `RetentionPolicyViolationError`.
- The verifier validates both cryptographic integrity (SHA-256 chain + Ed25519 signatures) and retention compliance across every entry in the ledger.
