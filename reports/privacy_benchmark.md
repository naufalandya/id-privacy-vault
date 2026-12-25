# id-privacy-vault Benchmark & Verification Report

- **Generated (UTC):** `2026-12-25T19:42:32.559711Z`
- **Runtime:** Python `3.13.14` on `Windows-11-10.0.26300-SP0`

## 1. Indonesian PII Recognizer Accuracy (Synthetic Corpus + Hard Negatives)

- **Corpus Scope:** `29` documents — `152` positive Indonesian PII entities across 8 entity types + `80` adversarial hard negatives (`232` total evaluated cases)
- **Hard-Negative Rejection Rate:** `100.00%` (`0` false positives on `80` adversarial traps)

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

## 2. Throughput & Latency Benchmark

- **Iterations:** `1000` multi-entity Indonesian prompts (`245` chars each)

| Operation | Throughput (docs/sec) | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: |
| Scrub + AES-256-GCM Tokenize | 2,610.2 | 0.4295 | 0.6439 | 0.8077 |
| Authenticated Rehydrate | 18,112.5 | 0.0622 | 0.0982 | 0.1438 |

- **Scrubbing character throughput:** `639,501.3` chars/sec

## 3. WORM Audit Ledger Verification

- **Cryptographic Chain Valid:** `True` (4/4 entries verified)
- **Retention Policy Compliant (>=365 days):** `True`
- **Zero Raw PII in Audit Ledger:** `True`
- **Cross-Tenant Rehydration Blocked & Logged:** `True`
- **Head Entry Hash (SHA-256):** `647cd7ab5813d53287e862e778682a5ed5d7f60f5846e4bd9e5da5819d36e8db`
