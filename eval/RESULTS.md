# DeScrypt — Milestone 6 Evaluation Results

- **Generated:** 2026-12-10T16:16:00Z
- **Config Hash:** `70249cca9ef5c669`
- **DEV Seed:** `42` (80 samples — used for threshold sweep & ablations)
- **TEST Seed:** `1337` (225 samples — unseen holdout evaluated once)

> **Hard Rule:** Thresholds and weights are tuned on **DEV** only. **TEST** is an unseen dataset generated with a distinct seed (`1337`).

## 1. Headline Metrics (Unseen TEST Set vs DEV Set)

| Metric | TEST (Unseen, Seed 1337) | DEV (Seed 42) |
| :--- | :--- | :--- |
| Tool-invoked rate | 99.3% (95% CI 98.0–100.0%, n=150) | 98.3% (95% CI 95.0–100.0%, n=60) |
| Clean terminal payload rate | 79.3% (95% CI 72.7–85.3%, n=150) | 88.3% (95% CI 80.0–96.7%, n=60) |
| Partial credit (exact/equiv chain) | 82.0% (95% CI 76.0–88.0%, n=150) | 86.7% (95% CI 76.7–95.0%, n=60) |
| Exact chain match rate | 82.0% (95% CI 76.0–88.0%, n=150) | 86.7% (95% CI 76.7–95.0%, n=60) |
| Detection TPR (FLAGGED/SUSPICIOUS) | 61.3% (95% CI 54.0–70.0%, n=150) | 68.3% (95% CI 56.7–80.0%, n=60) |
| Benign FPR (FLAGGED/SUSPICIOUS) | 0.0% (95% CI 0.0–0.0%, n=50) | 0.0% (95% CI 0.0–0.0%, n=12) *(low sample size)* |
| Benign Decoy FPR (FLAGGED/SUSPICIOUS) | 0.0% (95% CI 0.0–0.0%, n=25) | 0.0% (95% CI 0.0–0.0%, n=8) *(low sample size)* |
| Strict FLAGGED-only TPR | 8.0% (95% CI 4.0–12.7%, n=150) | 1.7% (95% CI 0.0–5.0%, n=60) |
| Strict FLAGGED-only Benign FPR | 0.0% (95% CI 0.0–0.0%, n=50) | 0.0% (95% CI 0.0–0.0%, n=12) *(low sample size)* |
| Indicator recall (planted found/total) | 76.9% (95% CI 72.0–81.2%, n=329) | 87.4% (95% CI 81.5–92.6%, n=135) |
| Median / p95 scan time | 10.5 ms / 87.6 ms | 10.8 ms / 92.9 ms |

- **Decoupling Metric (TEST):** 98.3% (95% CI 94.9–100.0%, n=59) — Fraction of malicious_like samples that scored below the SUSPICIOUS threshold (<25, e.g., harmless single-layer demos) yet still had at least 1 encoding layer peeled.

## 2. Breakdowns (TEST Set)

### By Language & Cross-Language

| Slice | Tool-Invoked | Clean Terminal Payload | Exact/Equiv Chain |
| :--- | :--- | :--- | :--- |
| JavaScript | 100.0% (95% CI 100.0–100.0%, n=75) | 81.3% (95% CI 72.0–89.3%, n=75) | 86.7% (95% CI 78.7–93.3%, n=75) |
| PowerShell | 98.7% (95% CI 96.0–100.0%, n=75) | 77.3% (95% CI 66.7–86.7%, n=75) | 77.3% (95% CI 66.7–86.7%, n=75) |
| Cross-language | 100.0% (95% CI 100.0–100.0%, n=27) | 70.4% (95% CI 51.8–88.9%, n=27) | 77.8% (95% CI 63.0–92.6%, n=27) |
| Single-language | 99.2% (95% CI 97.6–100.0%, n=123) | 81.3% (95% CI 74.8–87.8%, n=123) | 82.9% (95% CI 76.4–89.4%, n=123) |

### By Difficulty Tier

| Tier | Clean Terminal Payload | Indicator Recall |
| :--- | :--- | :--- |
| `easy` | 98.0% (95% CI 94.0–100.0%, n=50) | 90.5% (95% CI 84.5–95.7%, n=116) |
| `medium` | 83.9% (95% CI 74.2–93.5%, n=62) | 83.3% (95% CI 77.0–89.7%, n=126) |
| `hard` | 47.4% (95% CI 31.6–63.2%, n=38) | 49.4% (95% CI 39.1–60.9%, n=87) |

### By Layer Type

| Layer Type | Tool-Invoked | Clean Terminal Payload |
| :--- | :--- | :--- |
| `base64` | 100.0% (95% CI 100.0–100.0%, n=39) | 79.5% (95% CI 66.7–92.3%, n=39) |
| `char_code` | 100.0% (95% CI 100.0–100.0%, n=35) | 57.1% (95% CI 40.0–74.3%, n=35) |
| `deflate_base64` | 97.8% (95% CI 93.3–100.0%, n=45) | 80.0% (95% CI 66.7–91.1%, n=45) |
| `gzip_base64` | 97.4% (95% CI 92.3–100.0%, n=39) | 82.0% (95% CI 69.2–92.3%, n=39) |
| `hex` | 96.9% (95% CI 87.5–100.0%, n=32) | 65.6% (95% CI 50.0–81.2%, n=32) |
| `ps_encoded_command` | 100.0% (95% CI 100.0–100.0%, n=19) *(low sample size)* | 57.9% (95% CI 36.8–79.0%, n=19) *(low sample size)* |
| `string_reverse` | 100.0% (95% CI 100.0–100.0%, n=42) | 66.7% (95% CI 52.4–81.0%, n=42) |
| `string_split` | 97.5% (95% CI 92.5–100.0%, n=40) | 50.0% (95% CI 35.0–65.0%, n=40) |
| `url` | 100.0% (95% CI 100.0–100.0%, n=24) | 79.2% (95% CI 62.5–91.7%, n=24) |
| `xor_hex` | 100.0% (95% CI 100.0–100.0%, n=26) | 80.8% (95% CI 65.4–92.3%, n=26) |

## 3. Baseline Comparison (TEST Set)

| System | Tool-Invoked Rate | Clean Terminal Payload Rate | Exact/Equiv Chain Rate |
| :--- | :--- | :--- | :--- |
| DeScrypt (Full Beam=3) | 99.3% (95% CI 98.0–100.0%, n=150) | 79.3% (95% CI 72.7–85.3%, n=150) | 82.0% (95% CI 76.0–88.0%, n=150) |
| Baseline A: Base64 single-pass | 24.0% (95% CI 17.3–30.7%, n=150) | 0.0% (95% CI 0.0–0.0%, n=150) | 2.7% (95% CI 0.0–5.3%, n=150) |
| Baseline B Best (Baseline B (compression loop)) | 28.0% (95% CI 21.3–36.0%, n=150) | 10.7% (95% CI 6.0–15.3%, n=150) | 10.7% (95% CI 6.0–15.3%, n=150) |
| Baseline B Worst (Baseline B (charcodes loop)) | 10.7% (95% CI 6.0–16.0%, n=150) | 2.7% (95% CI 0.7–5.3%, n=150) | 2.7% (95% CI 0.7–5.3%, n=150) |
| Baseline C: Greedy (beam=1) | 99.3% (95% CI 98.0–100.0%, n=150) | 72.0% (95% CI 64.7–80.0%, n=150) | 75.3% (95% CI 68.0–82.0%, n=150) |

## 4. Ablation Study (DEV Set)

| Variant | Status | Clean Payload (Delta) | Tool-Invoked (Delta) | Decoy FPR (Delta) |
| :--- | :--- | :--- | :--- | :--- |
| `full_config (baseline)` | measured | 88.3% (+0.0%) | 98.3% (+0.0%) | 0.0% (+0.0%) |
| `no_beam_search (beam_width=1)` | measured | 80.0% (-8.3%) | 98.3% (+0.0%) | 0.0% (+0.0%) |
| `shallow_depth_limit (max_depth=3)` | measured | 58.3% (-30.0%) | 98.3% (+0.0%) | 0.0% (+0.0%) |
| `tiny_time_budget (max_time_sec=0.02)` | measured | 50.0% (-38.3%) | 71.7% (-26.7%) | 0.0% (+0.0%) |
| `decoy_mitigation_off (decoy_max_score=100)` | measured | 88.3% (+0.0%) | 98.3% (+0.0%) | 0.0% (+0.0%) |
| `lab_mode_off (reserved indicators=0 pts)` | measured | 88.3% (+0.0%) | 98.3% (+0.0%) | 0.0% (+0.0%) |
| `no_loop_protection` | `needs engine hook` | — | — | — |
| `readability_gain_penalty_off` | `needs engine hook` | — | — | — |
| `no_re_detection_per_layer` | `needs engine hook` | — | — | — |

## 5. Robustness Under Semantics-Preserving Mutations (TEST Set)

| Mutation | Retention Rate (95% CI) | Retained / Tested |
| :--- | :--- | :--- |
| `extra_whitespace` | 100.0% (95% CI 100.0–100.0%, n=119) | 119 / 119 |
| `crlf_line_endings` | 100.0% (95% CI 100.0–100.0%, n=119) | 119 / 119 |
| `wrapped_base64_76` | 39.7% (95% CI 28.8–50.7%, n=73) | 29 / 73 |
| `ps_keyword_case` | 100.0% (95% CI 100.0–100.0%, n=58) | 58 / 58 |
| `inserted_comments` | 99.2% (95% CI 97.5–100.0%, n=119) | 118 / 119 |
| `utf8_bom` | 100.0% (95% CI 100.0–100.0%, n=119) | 119 / 119 |

## 6. Threshold Sweep Proposal (DEV Set Only)

- **Current defaults:** `safe_max_score=24`, `suspicious_max_score=54`
- **Proposed (not applied):** `safe_max_score=24`, `suspicious_max_score=54`
- **Justification:** Threshold >= 25 achieves 68.3% DEV recall with 0.0% benign & decoy FPR (precision 100.0%). Not auto-applied; awaiting user approval.

## 7. Failure Taxonomy (TEST Set)

Total non-exact/failed `malicious_like` issues: **78 / 150**

| Cause | Count | Top Sample IDs |
| :--- | ---: | :--- |
| `MISSING_DECODER` | 0 | — |
| `DECODER_MISS` | 1 | tmal_001 |
| `WRONG_BEAM_CHOICE` | 2 | tmal_113, tmal_135 |
| `READABILITY_MISJUDGED` | 28 | tmal_006, tmal_008, tmal_010, tmal_011, tmal_019, tmal_034, tmal_063, tmal_066, tmal_069, tmal_074 |
| `BUDGET_OR_DEPTH` | 0 | — |
| `SCORING_MISS` | 47 | tmal_002, tmal_004, tmal_007, tmal_009, tmal_013, tmal_015, tmal_023, tmal_030, tmal_032, tmal_033 |
| `UNKNOWN` | 0 | — |

## 8. Comparison with Published Work (Context Only)

For broad context only, published multi-layer dynamic/static deobfuscation benchmarks on real-world malicious scripts (e.g., PowerDrive / PSDecode-style evaluations) report figures around **75.9%** tool-invoked rate, **33.9%** clean terminal payload recovery, and **~1%** benign false-positive rate. Those numbers were measured on different real-world malware corpora and are **not directly comparable** to DeScrypt's synthetic benchmarks.

## 9. Limitations and Honest Caveats

1. **Synthetic dataset bias:** All DEV and TEST scripts were created by our own Milestone 2 generator using reversible text stubs; therefore, these results are **not comparable** to published results on real in-the-wild malware.
2. **Real malware detection will be lower:** Real-world attackers use custom VM packers, multi-key encryption, and anti-analysis tricks not represented here.
3. **Static-only boundaries:** DeScrypt never executes scripts, so custom ciphers, runtime network keys, and environment-keyed payloads cannot be unpacked statically.
4. **SAFE is not a guarantee:** A `SAFE` verdict strictly means *no known malicious patterns were found* statically.
