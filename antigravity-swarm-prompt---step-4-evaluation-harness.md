# Antigravity Swarm Execution Prompt: Step 4 — Evaluation Harness (Alert Reduction, Latency & Hallucination Audit)

**Objective:** Execute every micro-step in **Step 4** of the *EdgeSBOM-Triage* implementation guide (`src/04_eval_harness.py`), running a controlled A/B evaluation across the Top-15 CVEs. You must run and log results **both without improvements (raw baseline)** and **with improvements (hardened implementation)** to quantify the impact of each engineering refinement.

**Swarm Execution Mode:** Use the `swarm` skill to delegate tasks cleanly across specialized agents (e.g., Baseline Runner, Verifier/Audit Agent, Metrics/Visualization Agent, and Documentation/Logger Agent). Ensure all artifacts and comparative logs are saved to their exact respective repository documents.

---

## Global Pre-Flight & Constraints

* **Target Scope:** Top-15 prioritized CVEs from `outputs/prioritized_risks.json`.
* **Model Consistency:** `Llama-3.2-3B-Instruct-Q4_K_M.gguf` (CPU via `llama-cpp-python`, `n_gpu_layers=0`, `n_threads=8`, `n_ctx=2048`, `temperature=0.0`, `seed=42`).
* **Schema:** Strict Pydantic v2 `RemediationChecklist` from `src/schemas.py`.
* **Memory & Timing:** Log TTFT, tokens/sec, total latency (s), and peak RSS RAM (`psutil.Process().memory_info().rss`) per checklist.

---

## Micro-Step 4.1: No-Graph & DGX Ceiling Runs

### Task A — Without Improvements (Raw Baseline)

1. Run the exact same Top-15 CVEs using the **CPU 3B No-Graph** setup (provide **only** `cve_id` and `package`—no NetworkX subgraph, no fix version).
2. Attempt the optional DGX vLLM ceiling run (`Qwen3.8-27B-FP8` or `Llama-3.3-70B-NVFP4`) using identical prompt, schema, and `temperature=0.0` **without** pre-flight checks or thinking-mode overrides.
3. Save raw No-Graph outputs to `outputs/checklists_nograph.jsonl`.
4. Log raw latency, failures, GPU collisions (if any), and thinking-mode latency inflation.

### Task B — With Improvements (Hardened)

1. Run a **pre-flight `nvidia-smi` check** before launching any DGX job to avoid colliding with other users.
2. Explicitly pass **`enable_thinking=False`** on `Qwen3.8` to prevent thinking-token latency inflation.
3. If the GPU is busy, gracefully skip the DGX run and proceed with the CPU GraphRAG vs. No-Graph ablation as the complete baseline, logging the fallback reason.
4. Save improved/verified outputs to `outputs/checklists_nograph.jsonl` (and `outputs/checklists_dgx_ceiling.jsonl` if DGX ran).

### Required Logging (`Micro-Step 4.1`)

* Append run metadata, pre-flight `nvidia-smi` status, and latency deltas (with vs. without `enable_thinking=False`) to `outputs/metrics_summary.json` and `LIMITATIONS.md`.

---

## Micro-Step 4.2: Deterministic Hallucination Verifier

### Task A — Without Improvements (Naive String Equality)

1. Build the deterministic verifier in `src/04_eval_harness.py` checking 4 criteria per checklist against NetworkX/Grype ground truth:
   * Exact `cve_id` match
   * Exact `package` match
   * Exact `fixed_version` match (including `"NO_FIX_AVAILABLE"`)
   * Zero invented `affected_assets` (100% must exist in `Reach(p)`)
2. Use **naive string equality (`==`)** for version strings and asset names.
3. Record the raw hallucination rate (%) and flag all failures.

### Task B — With Improvements (Normalized & Canonical Matching)

1. Add **version string normalization**: strip leading `v`/`V`, lowercase, and trim whitespace (e.g., `"v3.0.13"` matches `"3.0.13"`).
2. Add a **canonical alias map** built from `data/asset_profiles.json` to resolve asset name variants (e.g., `"node-red"` matches `"nodered/node-red:3.1.9"`).
3. Re-run the verifier on the exact same `outputs/checklists_graphrag.jsonl` and `outputs/checklists_nograph.jsonl`.
4. **Manual Cross-Check Gate:** Select and inspect at least **2 FAIL** cases (from No-Graph) and **2 PASS** cases (from GraphRAG) side-by-side to confirm zero remaining false positives.

### Required Logging (`Micro-Step 4.2`)

* Log the **Before vs. After** hallucination rates and the exact count of false positives eliminated (formatting mismatches like `v3.0.13` vs. `3.0.13`) in `outputs/metrics_summary.json`.
* Save the 2 FAIL / 2 PASS side-by-side audit traces to `outputs/sample_checklists/hallucination_audit_log.md`.

---

## Micro-Step 4.3: Metrics, Plots & Limitations Audit

### Task A — Without Improvements (Basic Summary)

1. Export basic metrics to `outputs/metrics_summary.json`: Schema Validity %, GraphRAG vs. No-Graph Hallucination Rate %, Alert Noise Reduction %, **Mean** CPU Latency (s), Tokens/sec, and Peak RAM (GB).
2. Generate 2 Matplotlib charts into `outputs/charts/`:
   * `alert_triage_shift.png` (Alert Triage Shift: CVSS-only vs. `R_prop`)
   * `hallucination_comparison.png` (GraphRAG vs. No-Graph Hallucination Rate)

### Task B — With Improvements (Distribution-Aware & Transparent Audit)

1. Upgrade `outputs/metrics_summary.json` to report **both median (`p50`) and `p95` latency** (capturing tail spikes instead of hiding behind the mean).
2. Include the raw **SBOM orphan ratio ($\rho$)** and sparse edge counts from Step 2.
3. Explicitly list the **3 real flaws caught manually** during the Step 4 audit as open research agenda items for the 10-week Warwick internship.
4. **Cross-Check Gate:** Programmatically verify that every number plotted on `outputs/charts/*.png` and written into `README.md` / SOP text matches `outputs/metrics_summary.json` exactly.

---

## Mandatory Repository Logging Checklist (Swarm Logger Agent)

Ensure every document below is updated with the verified **Without Improvements** vs. **With Improvements** comparison before completing the task:

* \[ \] **`src/04_eval_harness.py`**: Clean, executable harness supporting `--mode baseline` (no improvements) and `--mode improved` (all normalizations + `p50`/`p95` + pre-flight checks).
* \[ \] **`outputs/checklists_nograph.jsonl`**: Top-15 No-Graph baseline outputs with per-item TTFT, tok/s, latency, and peak RSS RAM.
* \[ \] **`outputs/metrics_summary.json`**: Locked metrics containing both `raw_baseline` and `improved` keys (Schema Validity %, Hallucination Rate %, Alert Noise Reduction %, Mean/`p50`/`p95` Latency, Tokens/sec, Peak RAM GB, and SBOM orphan ratio $\rho$).
* \[ \] **`outputs/charts/alert_triage_shift.png`** & **`outputs/charts/hallucination_comparison.png`**: High-resolution Matplotlib plots verified against JSON metrics.
* \[ \] **`outputs/sample_checklists/hallucination_audit_log.md`**: Side-by-side manual inspection of 2 FAIL (No-Graph) and 2 PASS (GraphRAG) checklists, plus false positives eliminated by normalization.
* \[ \] **`LIMITATIONS.md`**: Documented DGX pre-flight/fallback notes, raw vs. normalized verifier traps, tail latency spikes (`p95` vs. mean), SBOM orphan ratio ($\rho$), and the 3 manual flaws framed as Warwick research gaps.
* \[ \] **`README.md`**: Updated results table locking in the final verified metrics from `outputs/metrics_summary.json`.

**Final Output Summary:** Once all swarm agents finish, print a concise comparative table in chat showing **Baseline (Without Improvements)** vs. **Hardened (With Improvements)** across latency, hallucination rate, and false positives caught, and confirm all 7 files above are saved.