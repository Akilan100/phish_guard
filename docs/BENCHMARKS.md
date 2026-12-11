# Accuracy & Performance Benchmarks

All measurements below are from the frozen `v2.0.0-rc.1` release reports (`FINAL-ACCURACY-REPORT.md` and `FINAL-PERFORMANCE-REPORT.md`).

## Heuristic Accuracy Evaluation

Evaluated on **15,026 URLs** across **13,928 domain groups** (`5,853` legitimate, `9,173` phishing) from previously unseen PhreshPhish shards.

<div align="center">
  <img src="../assets/readme/accuracy-comparison.svg" alt="Accuracy comparison chart across PhishGuard Lite versions" width="100%">
</div>

| Engine | Warning TP / FP | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Original** | 435 / 8 | 41.79% | 98.19% | 4.74% | 9.05% | 0.14% | 0.6345 |
| **Step 01** | 526 / 17 | 42.34% | 96.87% | 5.73% | 10.83% | 0.29% | 0.6488 |
| **Step 02B** | 1,389 / 8 | 48.14% | 99.43% | 15.14% | 26.28% | 0.14% | 0.6565 |
| **Step 03** | 1,373 / 8 | 48.04% | 99.42% | 14.97% | 26.02% | 0.14% | 0.6564 |
| **Step 04** | 1,384 / 9 | 48.10% | 99.35% | 15.09% | 26.20% | 0.15% | 0.6571 |
| **Release (`2.0.0-rc.1`)** | **1,384 / 9** | **48.10%** | **99.35%** | **15.09%** | **26.20%** | **0.15%** | **0.6571** |

### Evaluation Context & Limitations

- At the high-risk threshold (`>= 70`), `Release` achieved `0.39%` recall with `0.00%` FPR (`0` false positives across 5,853 legitimate URLs).
- The heuristic engine intentionally prioritizes ultra-low false positives (`0.15%` warning FPR), which limits URL-only heuristic phishing recall to `15.09%`.
- Phishing prevalence in this cohort is ~61%, so precision is specific to this dataset.
- Known-threat database matching was evaluated separately on signed synthetic fixtures.

## Performance Evaluation

Measured on **Node v26.12.1 (Linux x86-64)** across **40,160 timed calls**.

<div align="center">
  <img src="../assets/readme/performance-comparison.svg" alt="Performance comparison chart across PhishGuard Lite versions" width="100%">
</div>

| Metric | Measured Result |
| --- | --- |
| **Scorer Latency (Median / P95 / P99)** | `9.84 µs` / `18.71 µs` / `28.51 µs` |
| **Scorer Throughput** | `88,666 URLs/sec` |
| **Chrome 156 Hover-to-DOM (Median / P95)** | `0.50 ms` / `0.60 ms` |
| **Scanner Analysis (P95)** | `19.99 µs` |
| **Signed Threat Import + DNR Sync** | `13.42 ms` (`1.75 MiB` worker JS heap on 1-entry fixture) |
