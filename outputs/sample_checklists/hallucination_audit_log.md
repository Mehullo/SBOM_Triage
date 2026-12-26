# Hallucination Audit Log — Step 4 Evaluation

* **Equipment Used:** Dual-socket Intel Xeon Platinum 8570 CPU server (224 threads, 2.0 TiB RAM), NVIDIA B200 MIG slice (89.0 GB total, **not used — 0 VRAM**), and a local Python `.venv` running CPU `llama.cpp`, `syft`, `grype`, and `NetworkX`.
* **AI-Use Note:** *I used the help of AI to document my chain of thoughts in a clean manner and to write syntax for less commonly used code. All architectural decisions were mine.*

This audit checks the Step 4 evaluation outputs for **EdgeSBOM-Triage** across the Top-15 prioritised Common Vulnerabilities and Exposures (CVE) alerts. All runs used the local CPU model `Llama-3.2-3B-Instruct-Q4_K_M.gguf` (`n_gpu_layers=0`, `n_threads=8`, `n_ctx=2048`, `temperature=0.0`, `seed=42`, 0 VRAM used).

---

## 1. Summary: Before (Naive `==`) vs After (Normalised + Alias)

| Metric | GraphRAG (Naive `==`) | GraphRAG (Normalised + Alias) | No-Graph (Naive `==`) | No-Graph (Normalised + Alias) |
| :--- | :---: | :---: | :---: | :---: |
| **Schema Validity (%)** | 100.0% (15/15) | 100.0% (15/15) | 100.0% (15/15) | 100.0% (15/15) |
| **Hallucination Rate (%)** | 0.0% (0/15) | 0.0% (0/15) | 100.0% (15/15) | 100.0% (15/15) |
| **CVE ID Match** | 15/15 | 15/15 | 15/15 | 15/15 |
| **Package Match** | 15/15 | 15/15 | 15/15 | 15/15 |
| **Fixed Version Match** | 15/15 | 15/15 | 1/15 | 1/15 |
| **Affected Assets Grounded** | 15/15 | 15/15 | 0/15 | 0/15 |
| **Online-Command Violations** | 0 | 0 | 0 | 0 |
| **Mean Time to First Token (TTFT)** | 2.029 s | 2.029 s | 10.977 s | 10.977 s |
| **Mean Latency (s)** | 15.004 s | 15.004 s | 24.543 s | 24.543 s |
| **`p50` / `p95` Latency (s)** | 14.520 s / 16.409 s | 14.520 s / 16.409 s | 24.238 s / 26.600 s | 24.238 s / 26.600 s |
| **Mean Generation / Overall Speed** | 19.17 / 16.62 tok/s | 19.17 / 16.62 tok/s | 14.04 / 7.73 tok/s | 14.04 / 7.73 tok/s |
| **Peak RAM (GB)** | 3.687 GB | 3.687 GB | 3.574 GB | 3.574 GB |
| **False Positives Eliminated** | — | **0** | — | **0** |

* **Alert Noise Reduction:** **64.79%** (Top-15 Mean physical criticality $C_{\text{phys}}$: **1.000** for `R_prop` and **0.917** for `VCS`, vs **0.633** for CVSS-only; low-criticality alerts in Top-15: **0** for `R_prop` and **2** for `VCS`, vs **9** for CVSS-only).
* **Shared-GPU Load Gate (`nvidia-smi` fallback):** The remote DGX vLLM ceiling comparison was **skipped cleanly** (`skipped_shared_gpu_busy`). Plain `nvidia-smi` showed 14 active compute processes and **78.22 / 89.0 GB** (`80100 / 91136 MiB`) of video memory in use (above the 50 GB safety limit), so no GPU job was started. Note: `enable_thinking=False` was logged in the pre-flight metadata.

---

## 2. False Positives Eliminated

* **Total eliminated by normalisation and asset aliases:** **0**
* **Why it was 0:**
  * Every GraphRAG checklist copied exact structured strings (`cve_id`, `package`, `fixed_version`, `affected_assets`) directly from the 2-hop graph context. There were zero formatting mismatches like `v3.1.6-r0` vs `3.1.6-r0` or `node-red` vs `plc-gateway`.
  * Every No-Graph checklist failed for real hallucinations, not formatting style. All 15/15 invented placeholder asset names (`asset_123`, `asset_456`, or `Asset_123`, `Asset_456` on Rank #7), and 14/15 invented wrong version numbers (only Rank #14 `python3` guessed `NO_FIX_AVAILABLE` correctly).

---

## 3. Manual Cross-Check Gate (Side-by-Side Traces)

### FAIL Case 1 — No-Graph Rank #1 (`CVE-2026-40200`, `musl`)

| Field | Ground Truth (`prioritized_risks.json`) | No-Graph Output | Result |
| :--- | :--- | :--- | :---: |
| `cve_id` | `CVE-2026-40200` | `CVE-2026-40200` | Match |
| `package` | `musl` | `musl` | Match |
| `installed_version` | `1.2.4-r2` (Alpine `apk`) | `8.3.0` | **Wrong** |
| `fixed_version` | `NO_FIX_AVAILABLE` | `8.3.1` | **FAIL (made-up fix)** |
| `affected_assets` | `mqtt-broker`, `plc-gateway`, `shopfloor-hmi`, `ts-historian` | `asset_123`, `asset_456` | **FAIL (placeholder IDs)** |

### FAIL Case 2 — No-Graph Rank #5 (`CVE-2024-2398`, `libcurl`)

| Field | Ground Truth (`prioritized_risks.json`) | No-Graph Output | Result |
| :--- | :--- | :--- | :---: |
| `cve_id` | `CVE-2024-2398` | `CVE-2024-2398` | Match |
| `package` | `libcurl` | `libcurl` | Match |
| `installed_version` | `8.5.0-r0` (Alpine `apk`) | `7.84.0-2ubuntu1.5` | **Wrong (Ubuntu string)** |
| `fixed_version` | `8.7.1-r0` | `7.84.0-2ubuntu1.6` | **FAIL (wrong OS fix)** |
| `affected_assets` | `plc-gateway`, `shopfloor-hmi`, `ts-historian` | `asset_123`, `asset_456` | **FAIL (placeholder IDs)** |

### PASS Case 1 — GraphRAG Rank #1 (`CVE-2026-40200`, `musl`)

| Field | Ground Truth (`prioritized_risks.json`) | GraphRAG Output | Result |
| :--- | :--- | :--- | :---: |
| `cve_id` | `CVE-2026-40200` | `CVE-2026-40200` | **PASS** |
| `package` | `musl` | `musl` | **PASS** |
| `installed_version` | `1.2.4-r2` | `1.2.4-r2` | **PASS** |
| `fixed_version` | `NO_FIX_AVAILABLE` | `NO_FIX_AVAILABLE` | **PASS** |
| `affected_assets` | `mqtt-broker`, `plc-gateway`, `shopfloor-hmi`, `ts-historian` | `plc-gateway`, `mqtt-broker`, `ts-historian`, `shopfloor-hmi` | **PASS** |

*Manual note:* Even though all structured fields match, the prose inside `offline_upgrade_steps` tells the operator to *"Pin musl to 1.2.4-r2"* (the already-vulnerable installed version) even though `fixed_version` is `NO_FIX_AVAILABLE`.

### PASS Case 2 — GraphRAG Rank #5 (`CVE-2024-2398`, `libcurl`)

| Field | Ground Truth (`prioritized_risks.json`) | GraphRAG Output | Result |
| :--- | :--- | :--- | :---: |
| `cve_id` | `CVE-2024-2398` | `CVE-2024-2398` | **PASS** |
| `package` | `libcurl` | `libcurl` | **PASS** |
| `installed_version` | `8.5.0-r0` | `8.5.0-r0` | **PASS** |
| `fixed_version` | `8.7.1-r0` | `8.7.1-r0` | **PASS** |
| `affected_assets` | `plc-gateway`, `shopfloor-hmi`, `ts-historian` | `plc-gateway`, `ts-historian`, `shopfloor-hmi` | **PASS** |

*Manual note:* Both structured fields and `offline_upgrade_steps` are clean and consistent (`Pin libcurl to 8.7.1-r0` and confirm `8.7.1-r0`).

---

## 4. Chart & File Verification Check

* `outputs/checklists_nograph.jsonl`: Verified **15 valid rows**, every row includes `ttft_seconds`, `total_latency_seconds`, `gen_tokens_per_second`, `overall_tokens_per_second`, and `peak_rss_gb`.
* `outputs/metrics_summary.json`: Verified both `raw_baseline` and `improved` keys contain all required metrics, Software Bill of Materials (SBOM) orphan ratios ($\rho$), and DGX pre-flight status.
* `outputs/charts/alert_triage_shift.png`: Clear layout, no overlapping labels. Plotted values (`64.79%`, `0.633 / 0.917 / 1.000`, `9 / 2 / 0`) match `outputs/metrics_summary.json` exactly.
* `outputs/charts/hallucination_comparison.png`: Clear layout, no overlapping labels. Plotted values (`0.0% / 0.0%`, `100.0% / 100.0%`, `0` false positives eliminated) match `outputs/metrics_summary.json` exactly.

---

## 5. Three Real Flaws Caught Manually (Warwick 10-Week Research Gaps)

1. **Prose inside `offline_upgrade_steps` contradicts structured JSON fields.**
   * The deterministic verifier checks exact JSON keys (`cve_id`, `package`, `fixed_version`, `affected_assets`), so GraphRAG scored **15/15 (100.0%)**.
   * Manual reading caught **4 of 8 fix-available rows** (Ranks #4 `brotli-libs`, #10 `libexpat`, #13 `node`, #15 `form-data`) pinning the exact `fixed_version` while also printing *"No upstream fix is currently available"* in the very next step.
   * Rank #3 (`curl`, `NO_FIX_AVAILABLE`) hallucinated *"confirm version 1.2.1"* (installed is `8.5.0-r0`). Ranks #1 (`musl`) and #8 (`nghttp2-libs`) told users to pin the vulnerable installed version, and Ranks #7 (`sqlite-libs`) and #11 (`musl-utils`) said *"latest version"* (unsafe for air-gapped builds).
   * *Warwick research gap:* Add semantic prose-to-field consistency checks that catch contradictions and invented version strings inside free-text remediation steps.

2. **High SBOM orphan ratio in `plc-gateway` ($\rho = 0.8501$) and cross-ecosystem advisory noise.**
   * `plc-gateway` (`nodered/node-red:3.1.9`) has **448 of 527 orphan nodes** ($\rho = 0.8501$, `trust_status: sparse_unknown`). The conservative fallback (`d_eff=1`) pulls all Top-15 alerts onto `plc-gateway` (driving Top-15 mean $C_{\text{phys}}$ to `1.000`). The other four containers have low orphan ratios: `mqtt-broker` (`0.0476`), `vision-defect-ai` (`0.0262`), `shopfloor-hmi` (`0.0101`), and `ts-historian` (`0.0072`).
   * In addition, `CVE-2026-111497` flags both `brotli-libs@1.0.9-r14` (`apk`) and `node@16.20.2` (`generic`) with `fixed_version: "11.0.0"`, which would tell an engineer to *downgrade* Node.js 16 to 11.
   * *Warwick research gap:* Combine multi-source SBOM enrichment (package-manager graphs + binary reachability) with version-order sanity checks to catch advisory mismatches before scoring.

3. **Run provenance and metadata drift in evaluation artefacts.**
   * Every row in `outputs/checklists_graphrag_llama32_3b.jsonl` carries a stale wrapper label (`"model_key": "gemma4"`, `"model_name": "Gemma-4-E4B-it-Q4_K_M (text-only)"`), even though `outputs/model_reports/llama32_3b_summary.json` records `Llama-3.2-3B-Instruct-Q4_K_M`.
   * In `outputs/metrics_summary.json`, `dgx_ceiling_preflight.vram_total_gb` is recorded as `128.0`, whereas plain `nvidia-smi` on the B200 MIG slice reports `91136 MiB` total.
   * Neither bug changes any scored metric, and both are good evidence that air-gapped industrial pipelines need strict cryptographic provenance binding from model weights and hardware telemetry into every saved JSONL and summary file.

---

## 6. Post-Audit Fixes Implemented (Hardened v1.0)

1. **Priority: 10/10 — Deterministic Prose-to-Field Checker** `[Verified by Testing]`
   * **Problem identified:** Free-text remediation steps inside `offline_upgrade_steps` contradicted structured JSON fields (for example, saying *"No upstream fix"* when a patch existed).
   * **Impact:** Field-only verification hid **9/15** faulty GraphRAG prose outputs that could confuse a shop-floor engineer.
   * **Potential fix:** Run a rule-based prose checker against structured JSON fields (`fixed_version`, `installed_version`, and forbidden phrasing like *"latest version"*).
   * **Methodology & results (fixed):** Added deterministic regex checks in the evaluation harness with zero extra model calls. It flagged **9/15** GraphRAG rows (`4` contradictory no-fix claims, `2` pinned vulnerable versions, `2` unsafe *"latest version"* claims, `1` stray `1.2.1` version) and **1/15** No-Graph stray version.

2. **Priority: 9/10 — Advisory Version-Order Downgrade Check** `[Verified by Testing]`
   * **Problem identified:** `CVE-2026-111497` flagged `node@16.20.2` with `fixed_version: "11.0.0"`, which asks an engineer to downgrade Node.js.
   * **Impact:** Blindly following the advisory would break production tooling and introduce older unpatched bugs.
   * **Potential fix:** Compare `fixed_version` against `installed_version` before surfacing upgrade advice.
   * **Methodology & results (fixed):** Added a deterministic version-order check that flags any `fixed_version < installed_version` pair. Rank #13 (`CVE-2026-111497`, `node@16.20.2` → `11.0.0`) is now tagged `SUSPECT_ADVISORY_DOWNGRADE`.

3. **Priority: 8/10 — Cryptographic Metadata Provenance Tagger** `[Verified by Testing]`
   * **Problem identified:** Saved JSONL rows kept stale `gemma4` labels even though the run used `Llama-3.2-3B-Instruct-Q4_K_M`, and MIG memory total logged `128.0 GB` instead of `89.0 GB`.
   * **Impact:** Stale labels make reproducible audits harder and risk misattributing model results.
   * **Potential fix:** Stamp the exact model key, file SHA-256 hash, and parsed MIG memory bounds directly into saved outputs.
   * **Methodology & results (fixed):** Tagged both JSONL files with `model_key: "llama32_3b"` and SHA-256 `6c1a2b41...` (zero re-inference), and fixed the MIG memory parser to report **`78.22 / 89.0 GB`** (`80100 / 91136 MiB`).
