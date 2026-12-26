# Limitations & Future Ideas

A short, honest list of the main gaps in **EdgeSBOM-Triage v1.0** and how I plan to fix them in my 10-week University of Warwick research project.

## Equipment Used
- **CPU server:** Dual-socket Intel Xeon Platinum 8570 (`224` threads, `2.0 TiB` Random Access Memory [RAM]).
- **GPU slice:** NVIDIA B200 Multi-Instance GPU (MIG) slice (`89.0 GB` total) — **not used (`0` VRAM)** because other jobs filled `78.22 GB`.
- **Local stack:** Python `.venv` running CPU `llama.cpp` (`Q4_K_M` 4-bit quantised models), Anchore `syft`, `grype`, and `NetworkX` fully offline.

> **AI-use note:** I used the help of AI to document my chain of thoughts in a clean manner and to write syntax for less commonly used code. All architectural decisions were mine.

---

### 1. Sparse `plc-gateway` SBOM & Fallback Warning Fatigue *(Priority: 10/10)*
- **Tag:** `[Verified by Testing]` (counts, ratios, and file inspection) · `[Personal Opinion]` (operator warning fatigue)
- **Problem identified:** Default container scans leave **465** orphan packages across 5 containers, with `plc-gateway` carrying **448 of 527** orphans (orphan ratio **`0.8501`**, `trust_status: sparse_unknown`). All `70` declared links in `plc-gateway.cdx.json` are `apk`, while all **`519` `npm` packages** list `package.json` paths with zero dependency edges, forcing all 10 of my Top-10 alerts onto `plc-gateway` with the same `LOW_SPARSE_SBOM` banner.
- **Impact:** Missing links hide real package depth, let blunt `d_eff = 1` fallback edges dominate the top queue, and risk making engineers ignore repeated warning labels.
- **Potential fix:** Extract `npm` lockfiles and build-time manifests during input collection so real parent-child links replace fallback edges and warnings stay rare.

### 2. Prose Contradicts JSON & Weak `NO_FIX_AVAILABLE` Obedience *(Priority: 9/10 — Detection Fixed in v1.0)*
- **Tag:** `[Verified by Testing]` (automated audit and 8-model screen) · `[Personal Opinion]` (trust impact on engineers)
- **Problem identified:** Even when small models pass **15/15** schema checks, free-text upgrade steps can contradict structured JSON fields or miss unpatched warnings. In my 6-model screen, `Phi-4-Mini` (`0/7`), `Ministral-3-3B` (`0/7`, `13/15` exact), `SmolLM3-3B` (`1/7`), `IBM-Granite-4.0-Micro` (`1/7`), and `Qwen3-4B` (`1/7`) mostly ignored `NO_FIX_AVAILABLE` rules, while `Qwen3.5-4B` gave premature patch steps on `2/7` rows and speculated exploit claims on `11/15` rows (versus `1/15` on `Gemma-4-E4B` and `0/15` on `Llama-3.2-3B-Instruct`).
- **Impact:** A field-only check misses misleading prose, which can trick Operational Technology (OT) engineers into chasing non-existent patches or pinning vulnerable versions.
- **Potential fix:** Split the 1-shot prompt into separate fix and no-fix examples, include a 1–2 line official Common Vulnerabilities and Exposures (CVE) summary in the subgraph, and reject drafts that fail prose rules.
- **Methodology & results (fixed detection):** I added `audit_prose_consistency()` to `src/04_eval_harness.py` and ran `--skip-llm` on CPU (`0` VRAM). It automatically flagged **`9/15`** Graph-Retrieval-Augmented Generation (GraphRAG) rows (`4` contradictory *"no upstream fix"* claims, `2` pinned vulnerable versions, `2` *"latest version"* claims, and `1` stray version `1.2.1`) and **`1/15`** No-Graph stray-version claim.

### 3. Upstream Scanner Downgrade Anomaly (`CVE-2026-111497`) *(Priority: 9/10 — Detection Fixed in v1.0)*
- **Tag:** `[Verified by Testing]` (scanner output and version-order checker)
- **Problem identified:** `grype` reported `fixed_version = 11.0.0` for `node@16.20.2` (Rank #13) and `brotli-libs@1.0.9-r14` (Rank #4), and strict grounding made the models copy `11.0.0` verbatim.
- **Impact:** GraphRAG stops model invention, but it blindly passes through broken upstream patch advisories — including unsafe downgrades.
- **Potential fix:** Gate suspicious advisories before model inference using ecosystem-aware version checks and cross-source advisory matching.
- **Methodology & results (fixed detection):** I added `check_fix_version_order()` to `src/04_eval_harness.py` and ran `--skip-llm` on CPU (`0` VRAM). It automatically flagged Rank #13 (`CVE-2026-111497`, `node@16.20.2` → `11.0.0`) as `SUSPECT_ADVISORY_DOWNGRADE`.

### 4. Missing Exploit-Activity Signals (KEV & EPSS) *(Priority: 8/10)*
- **Tag:** `[Cited Research]` (CISA KEV and EPSS definitions) · `[Verified by Testing]` (`NDCG@10` comparison)
- **Problem identified:** Against **`1,867`** CISA Known Exploited Vulnerabilities (KEV) entries (**`8`** matched packages in my corpus), `R_prop` scored `NDCG@10 = 0.1089` versus `0.1776` for Common Vulnerability Scoring System (CVSS)-only because shared hubs (`musl`, `zlib`) pushed actively exploited bugs (`node`, `glibc`, `openssh`) lower.
- **Impact:** A graph built only on static CVSS scores and links misses whether attackers are actively using a flaw today.
- **Potential fix:** Fold offline KEV and Exploit Prediction Scoring System (EPSS) feeds into the starting risk score inside my air-gapped snapshot step.

### 5. Hand-Picked Criticality Weights & Formula *(Priority: 8/10)*
- **Tag:** `[Cited Research]` (ISA-95 factory tiers) · `[Personal Opinion]` (parameter choice)
- **Problem identified:** My physical importance weights ($C_{\text{phys}}$: `1.00`, `0.75`, `0.50`, `0.50`, `0.25`) are coarse tiers and my decay/aggregation settings ($\gamma = 0.85$, $\alpha = 0.15$) were chosen by design rather than measured from real downtime costs.
- **Impact:** Equal weights (`0.50`) hide cost gaps between machines, and different formula shapes could reorder borderline alerts.
- **Potential fix:** Calibrate continuous $C_{\text{phys}}$ weights and test alternate risk formulas with UK manufacturing engineers at Warwick.

### 6. Shared-GPU Load Gate & Untested Large-Model Ceiling *(Priority: 7/10 — MIG Parser Fixed in v1.0)*
- **Tag:** `[Verified by Testing]` (`nvidia-smi` fallback reading)
- **Problem identified:** On the shared DGX container, `nvidia-smi --query-gpu` returned `[Insufficient Permissions]`, and my earlier plain parser wrongly read the `128.0 GB` BAR1 line instead of the real Multi-Instance GPU (MIG) slice total (`91136 MiB`).
- **Impact:** Because **14** active compute processes used **`78.22 / 89.0 GB`** (`> 50 GB` gate), my `vLLM` ceiling job was safely skipped (`skipped_shared_gpu_busy`, `enable_thinking=False` logged), leaving Step 4 CPU-only for now.
- **Potential fix:** Re-run the `vLLM` ceiling comparison during a quiet GPU window to measure how close 3B–4B CPU models come to a large reference model.
- **Methodology & results (fixed parser):** I updated `check_dgx_gpu_preflight()` in `src/04_eval_harness.py` to ignore BAR1 rows and parse the exact MIG line (`80100 / 91136 MiB`, **`78.22 / 89.0 GB`**).

### 7. Provenance & Metadata Drift in Saved Outputs *(Priority: 7/10 — Fixed in v1.0)*
- **Tag:** `[Verified by Testing]` (JSONL file inspection and hash check)
- **Problem identified:** Saved rows in `outputs/checklists_graphrag_llama32_3b.jsonl` kept stale wrapper labels (`"model_key": "gemma4"` / `"Gemma-4-E4B-it-Q4_K_M"`) even though the run used `Llama-3.2-3B-Instruct-Q4_K_M`.
- **Impact:** Wrong labels do not change any scored numbers, but they hurt audit trust in strict offline industrial reviews.
- **Potential fix:** Always stamp exact model filenames and SHA-256 weight hashes automatically at save time.
- **Methodology & results (fixed):** I ran `--tag-metadata-only` on CPU (`0` VRAM, zero model inference) and stamped `model_key: "llama32_3b"`, `Llama-3.2-3B-Instruct-Q4_K_M.gguf`, and SHA-256 `6c1a2b41161032677be168d354123594c0e6e67d2b9227c84f296ad037c728ff` onto all **15/15** rows of both JSONL files.

### 8. Server-Grade CPU Speed vs. Factory Hardware & Tail Latency *(Priority: 7/10)*
- **Tag:** `[Verified by Testing]` (benchmark latency and memory logs) · `[Personal Opinion]` (small-factory PC gap)
- **Problem identified:** My fastest CPU runs used `16` pinned threads on a server-grade Xeon (`224` threads, `2.0 TiB` RAM), and running `12` parallel workers saturated RAM bandwidth (`8.37 → 2.91 tok/s`). Even with `n_threads=8` on `Llama-3.2-3B-Instruct-Q4_K_M`, GraphRAG took **`15.004 / 14.520 / 16.409 s`** (mean / p50 / p95; mean Time to First Token [TTFT] **`2.029 s`**, peak RAM **`3.687 GB`**), while unpinned `Gemma-4-E4B` (`21.2 s` TTFT) and `Qwen3.5-4B` (`26.4 s` TTFT) re-read a `591`-token system prompt on every alert.
- **Impact:** Real UK shop-floor PCs have fewer cores and slower memory bandwidth, so bulk scans across hundreds of alerts will be noticeably slower, especially on tail (`p95`) alerts.
- **Potential fix:** Trim the system prompt below `250` tokens, reuse Key-Value (KV) prefix caching, compile `llama.cpp` with native `AVX-512` flags, and re-benchmark on 4–8 core edge hardware.
- **Methodology & results (tested on laptop, 2026-12-27):** I ran the exact same `Llama-3.2-3B-Instruct-Q4_K_M.gguf` locally on an AMD Ryzen 7 7840HS (`15.29 GB` RAM) + RTX 4050 (`6,141 MiB` VRAM) via `src/benchmark_laptop.py` (Top-3 GraphRAG alerts, **`3/3`** valid). CPU (`-ngl 0`, `n_threads=8`) hit **`26.908 s`** mean latency (`6.102 s` TTFT, `13.68 tok/s`, `3.767 GB` RAM, `0 MiB` VRAM); RTX 4050 CUDA (`-ngl 99`) hit **`4.871 s`** mean latency (`0.345 s` TTFT, `61.74 tok/s`, `2.671 GB` RAM, `2,289 MiB` VRAM delta). Full details are in `OBSERVATIONS.md` **#12**.

### 9. Grammar Field-Leak Artefacts on `Qwen3.5-4B` *(Priority: 6/10)*
- **Tag:** `[Verified by Testing]` (output scan across 15 checklists)
- **Problem identified:** `Qwen3.5-4B` passed **15/15** schema checks yet leaked `"airgapped_mitigation["` into `offline_upgrade_steps` (`16` artefacts across `15/15` rows), whereas `Gemma-4-E4B`, `Llama-3.2-3B-Instruct`, and `Qwen3-4B` all had **`0`** leaks.
- **Impact:** Valid JavaScript Object Notation (JSON) syntax alone does not guarantee readable checklists, and broken tokens hurt operator trust.
- **Potential fix:** Enforce `max_length=3` in the grammar constraint and prefer `Llama-3.2-3B-Instruct` or `Gemma-4-E4B` for production checklists.

### 10. Scanner Data Quirks & Naive Audit Traps *(Priority: 6/10)*
- **Tag:** `[Verified by Testing]` (`syft`/`grype` tests and verifier audits)
- **Problem identified:** Newer `syft` versions default to CycloneDX 1.7 (and `--enrich` calls the internet), `grype` mixes CVSS v2/v3 scores with empty `fix.versions: []`, a naive keyword check false-flagged `"hmi"` inside valid firewall advice on `libexpat` (Rank #10), and raw `==` string checks can break on prefixes (`v3.1.6-r0`) or container aliases (`node-red` vs `plc-gateway`) — even though both raw and normalised verifiers gave **`0.0%`** (GraphRAG) vs **`100.0%`** (No-Graph) here.
- **Impact:** Format drift, hidden web calls, and brittle text checks can silently break offline pipelines or over-count hallucinations.
- **Potential fix:** Keep CycloneDX 1.5 pinned with enrichment off, keep CVSS v3.x-first selection and normalised/alias verifier checks enabled by default, and add CVSS v4.0 plus unit tests for tricky prefixes.

### 11. v1.0 Scope Boundaries *(Priority: 5/10)*
- **Tag:** `[Personal Opinion]` (prototype scoping decision)
- **Problem identified:** This baseline covers `5` pinned containers, static dependency links (not live runtime call graphs), `4`-bit quantised Small Language Models (SLMs), and automated checks without human trials.
- **Impact:** It proves offline feasibility cleanly, but it is not yet a full factory deployment study.
- **Potential fix:** Expand to 15–20 embedded/edge images, test more quantisations, and run usability trials with OT engineers.

---

## Recommended Research Additions (For Warwick)

1. **`Priority: 10/10` — Enrich `plc-gateway` `npm` Lockfile Graphs:** Parse the **`519`** `package.json` paths and `npm` lockfiles to cut `plc-gateway`'s orphan ratio well below `0.8501` and measure how Top-15 rankings shift (`[Verified by Testing]` motivation).
2. **`Priority: 9/10` — Integrate Offline KEV & EPSS Feeds:** Add static snapshot feeds of exploit activity into the starting vulnerability score and re-measure `NDCG@10` against the current `0.1089` baseline (`[Cited Research]` + `[Verified by Testing]`).
3. **`Priority: 8/10` — Run the DGX `vLLM` Ceiling Comparison:** During an idle GPU window, compare `Llama-3.2-3B-Instruct` and `Gemma-4-E4B` against a large reference model (`enable_thinking=False`) on prose accuracy and downgrade spotting (`[Personal Opinion]` research goal).
4. **`Priority: 8/10` — Two-Template Prompts & Automated Prose Gating:** Split fix vs. no-fix 1-shot examples and reject any draft triggering `audit_prose_consistency()` before showing it to an operator (`[Verified by Testing]` gap).
5. **`Priority: 7/10` — Consumer-Grade Edge Hardware & Operator Usability Study:** Re-benchmark latency and RAM on a 4-core/8-core mini-PC and evaluate checklist clarity with real UK manufacturing engineers (`[Personal Opinion]` impact validation).

### 12. Strict Schema Blocks Honest Abstention on Missing Evidence *(Logged: 2026-12-27)*
- **What we saw:** In Experiment A (No-Graph), ChatGPT (`GPT-6 Luna`) honestly returned `affected_assets: []` and `"UNKNOWN"` versions — which broke `min_length=1` in `src/schemas.py` (`0/15` strict schema valid), while our grammar-constrained `Llama-3.2-3B` passed `15/15` schema checks by inventing fake assets and patch versions.
- **Why it matters:** Forcing an offline Small Language Model (SLM) to always fill every field makes it guess when Software Bill of Materials (SBOM) or Common Vulnerabilities and Exposures (CVE) data is missing, which can mislead factory engineers.
- **How to improve it later:** In v2.0, allow an explicit `"UNKNOWN"` value and `min_length=0` (with an optional `abstain_reason` field) so offline models can abstain safely instead of inventing facts.
