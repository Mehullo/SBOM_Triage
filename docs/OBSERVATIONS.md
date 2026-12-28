# Observations & Key Decisions

> **Update, 28 December 2026: the `v3` run replaces every `v1` and `v2_final` model score below.** The older numbers stay as history. Use `outputs/v3/`, `outputs/orr_summary.json` and the README for current results. These older claims were wrong or are out of date:
> - The false `11.0.0` fix came from **my code**, not from the `grype` scanner. It is fixed.
> - The `7` "online commands" from `gpt-oss-120b` were all installs of files copied by USB. My check was too strict. In `v3` it has `3` flags, for `apk add` steps that left out the offline option.
> - My GPU scripts gave larger models the wrong prompt on "no fix" alerts, so a small model did **not** beat the `27B`. In `v3` the `27B` passes `15/15` and the `3B` passes `10/15`.
> - I removed two charts, `downgrade.png` and `sweet_spot_9b.png`, because they showed those older results.

My notes on the main findings and design choices in **EdgeSBOM-Triage v1.0**.

## Equipment Used
- **Shared server:** Intel Xeon Platinum 8570 Central Processing Unit (CPU) with `2.0 TiB` Random Access Memory (RAM) for offline testing, plus a shared NVIDIA B200 Graphics Processing Unit (GPU) slice used only for large-model ceiling runs and LLM-as-a-judge scoring (stopped cleanly afterwards).
- **Consumer laptop:** AMD Ryzen 7 7840HS (`15.29 GB` RAM) and NVIDIA RTX 4050 (`6,141 MiB` Video RAM [VRAM]) for realistic shop-floor speed checks.
- **Software stack:** Offline Python environment running `llama.cpp` (4-bit quantised models), Anchore `syft`, `grype`, and `NetworkX`.

> **AI-Use Disclosure:** I used the help of AI to document my chain of thoughts in a clean manner and to write syntax of not commonly used code. The architectural decisions were up to me.

## Evidence Labels
- **`[Verified by Testing]`** — directly measured in my scripts, benchmarks, or test suite.
- **`[Cited Research]`** — drawn from published papers or industry standards.
- **`[Personal Opinion]`** — my own engineering judgement, scoping choice, or future plan.

*Note: All Graph-Retrieval-Augmented Generation (GraphRAG) models tested across v1.0 and `v2_final` achieved `100%` (`15/15`) JavaScript Object Notation (JSON) schema validity under grammar enforcement; the points below cover where the models differ (grounding, prose obedience, air-gap safety, speed, memory, and judge agreement).*

---

### 1. GraphRAG Eliminates Field Hallucinations Where Every No-Graph Model Fails (`0/15`) *(Priority: 10/10)* `[Verified by Testing]` `[Cited Research]`
- **Problem identified:** Without local 2-hop graph context (No-Graph baseline), *every* tested model scored **`0/15`** exact field match—including offline `Llama-3.2-3B-Instruct` (`15/15` field hallucinations, `24.543 s` mean latency, `10.977 s` Time to First Token [TTFT]), `Qwen3.8-27B-FP8` (`0/15`, `15/15` `stray_version_number`), `GPT-6 Luna` (web OFF and ON: returned `"UNKNOWN"` and `[]`), and `Gemini Helium-Medium` (web ON: `"INVENTORY_REQUIRED"`, defaulted all `15` fixes to `"NO_FIX_AVAILABLE"`).
- **Impact:** Even frontier cloud Large Language Models (LLMs) with live internet access cannot know which private package versions or shop-floor assets sit inside air-gapped factory containers.
- **Potential fix:** Keep the local Software Bill of Materials (SBOM) and `NetworkX` subgraph (`<500` tokens) as the mandatory source of truth for asset grounding across every model size.
- **Methodology:** I compared paired No-Graph vs. GraphRAG runs across local CPU `llama.cpp`, DGX `vLLM`, and cloud models using exact field checks and a deterministic 7-claim RAGAS-style Faithfulness score (Es et al., *EACL 2024*; `outputs/orr_summary.json`).
- **Results:** GraphRAG lifted exact field grounding from `0/15` to **`15/15`** on `Llama-3.2-3B` (cutting latency from `24.543 s` to **`15.004 s`** and TTFT from `10.977 s` to **`2.029 s`** at `3.687 GB` RAM), `Qwen3.8-27B-FP8`, and `GPT-6 Luna` (web OFF). RAGAS Faithfulness jumped across every paired model (`Qwen3.8-27B-FP8`: `0.4286 → 1.0000`; `GPT-6 Luna`: `0.2857 → 1.0000`; `Llama-3.2-3B`: `0.5714 → 0.9143` in v1 and **`0.9524`** in `v2_final`).

### 2. Cyber-Physical Graph Ranking Cuts Alert Fatigue by `64.79%` Over CVSS-Only *(Priority: 10/10)* `[Verified by Testing]` `[Cited Research]`
- **Problem identified:** Scanning `5` pinned containers produced **`2,707`** raw Common Vulnerabilities and Exposures (CVEs) (`2,021` unique `(package, cve_id)` pairs), and Common Vulnerability Scoring System (CVSS)-only sorting pushed #1–#4 onto `ts-historian` (`0.50`) and #8–#9 onto `shopfloor-hmi` (`0.25`).
- **Impact:** Flat severity sorting buries Programmable Logic Controller (PLC) risks under lower-impact dashboard noise and overwhelms small engineering teams.
- **Potential fix:** Rank vulnerable packages by directed cyber-physical reachability (`Asset -> Package -> Vulnerability`) using `R_prop` without needing historical breach training data.
- **Methodology:** I built the directed `NetworkX` graph (`1,502` package nodes, `2,877` total nodes, `4,654` edges after adding `515` `npm` path edges) and compared `R_prop` against CVSS-only and the Vulnerability Cascade Score (VCS) baseline (`outputs/metrics_summary.json`).
- **Results:** Across `274` vulnerable packages (`142` Critical/High), `R_prop` cut alert fatigue by **`64.79%`**, raised Top-15 mean criticality from **`0.633`** (CVSS-only) and **`0.817`** (`VCS`) to **`1.000`**, and dropped low-criticality Top-15 alerts from **`9`** (CVSS-only) and **`4`** (`VCS`) to **`0`**.

### 3. Hardened `v2_final` Pipeline: CPU `Llama-3.2-3B` Leads Operator-Ready Rate (`66.67%`) *(Priority: 10/10)* `[Verified by Testing]`
- **Problem identified:** On v1 prompts, Small Language Models (SLMs) suffered from prompt contamination (`1.2.1` leak and mixed fix/no-fix rules), late downgrade blocking (`node@16.20.2 → 11.0.0`), and three regular expression (regex) blind spots; after fixing `plc-gateway` `npm` edges (`0.8501 → 0.0095`), the Top-15 queue also shifted.
- **Impact:** Without clean prompt separation and hard Stage 1 safety gates, small models emit noisy prose while giant models (`120B`) still break air-gap command rules.
- **Potential fix:** Keep split Fix vs. No-Fix templates without hardcoded versions, pre-inference downgrade gating, 1-line offline CVE summaries, and `ONLINE_COMMAND_PATTERNS` blocking enabled as permanent defaults on every model size.
- **Methodology:** I re-ran all 4 key models on the aligned `v2_final` Top-15 with hardened `src/03_graphrag_slm.py` and scored them with `evaluate_record_set()` (`outputs/v2_final_comparison.json`).
- **Results:** CPU `Llama-3.2-3B-Instruct` (`0` VRAM) ranked **#1 in Operator-Ready Rate (ORR) at `66.67%`** (`0.9524` faithfulness, `97.78%` unique mitigations, `0` online violations, `11/15` clean prose), beating `Qwen3.8-27B-FP8` (`60.0%` ORR, `1` online violation, `100.0%` unique), `Gemma-4-E4B-it` (`53.33%` ORR, `0` online violations, `9/15` clean prose), and `openai/gpt-oss-120b` (`40.0%` ORR, **`7`** online-command violations, `12/15` raw clean prose, `100.0%` unique). All 4 models blocked the Rank #13 downgrade pre-inference.

### 4. Scaling Ladder (`3B → 7B → 9B → 27B → 120B`): Higher Prose Quality, Same Downgrade Trap *(Priority: 9/10)* `[Verified by Testing]`
- **Problem identified:** Because my `3B` CPU model already matched larger models on structured field grounding (`15/15` in v1), I needed to isolate what `7B`, `9B`, `27B`, and `120B` open-weights models actually improve.
- **Impact:** Separating prose gains from memory cost and safety limits shows when a zero-VRAM shop-floor model is enough and proves deterministic safety checks are needed at every scale.
- **Potential fix:** Use `Llama-3.2-3B-Instruct` for fast zero-VRAM bulk triage, `Qwen3.5-9B-Q4_K_M` when zero-VRAM clean prose matters more than speed, and `Qwen3.8-27B-FP8` / `openai/gpt-oss-120b` as open-weights quality ceilings—always behind deterministic prose and downgrade gates.
- **Methodology:** I benchmarked all 5 model scales offline on the same v1 Top-15 GraphRAG inputs (`temperature=0.0`, `seed=42`; `outputs/mistral7b_summary.json`, `outputs/qwen35_9b_summary.json`, `outputs/qwen38_27b_summary.json`, `outputs/gptoss120b_summary_v2.json`).
- **Results:** Prose cleanliness rose sharply with model size, yet **all 5 scales (`3B → 120B`) blindly copied `node@16.20.2 → 11.0.0`** on Rank #13 before pre-inference gating, proving model scale alone cannot replace deterministic downgrade checks.

| Model (v1 Top-15 GraphRAG) | Hardware | Exact Fields | Clean Prose | Mean Latency (s) | Memory Footprint |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Llama-3.2-3B-Instruct** (`Q4_K_M`) | CPU (`0` VRAM) | 15/15 | 6/15 | 15.004 | **3.687 GB RAM** |
| **Mistral-7B-Instruct-v0.3** | DGX GPU | 14/15 | 14/15 | **7.082** | ~15 GB VRAM |
| **Qwen3.5-9B** (`Q4_K_M`) | CPU (`0` VRAM) | **15/15** | **15/15** | 72.440 | 8.414 GB RAM |
| **Qwen3.8-27B-FP8** | DGX GPU | **15/15** | **15/15** | 11.107 | ~33.8 GB VRAM |
| **openai/gpt-oss-120b** (`max_tokens=2048`) | DGX GPU | **15/15** | 14/15 raw (15/15 sem.) | 32.252 (`72.04 s` wall) | ~66.23 GiB VRAM |

### 5. Position-Swapped LLM-as-a-Judge: `Qwen3.8-27B-FP8` Hits `90.0%` Human Agreement *(Priority: 9/10)* `[Verified by Testing]` `[Cited Research]`
- **Problem identified:** Regex checks cannot measure soft operational usefulness, yet single-pass LLM judging suffers severe order bias, and `openai/gpt-oss-120b` as a judge agreed with my manual labels on only **`8/15` (`53.3%`)** alerts with **`18/45` (`40.0%`)** position-swap washouts (including `8/15 = 53.3%` on `Llama-3B-v2` vs `Gemma-4-v2`, confirming Zheng et al., *MT-Bench*, NeurIPS 2023).
- **Impact:** An uncalibrated or single-pass judge turns rankings into noise and misses factual flaws (such as a dropped `shopfloor-hmi` asset or stray `1.2.1` version).
- **Potential fix:** Keep two-order **MT-Bench** position swapping mandatory, use `Qwen/Qwen3.8-27B-FP8` as the sole default Stage 2 judge behind Stage 1 deterministic gates, and always report raw human agreement alongside Cohen's Kappa ($\kappa$) plus a self-preference note when a model judges its own checklists.
- **Methodology:** I parallelised `src/05_llm_judge_gptoss.py` (`--workers 30`, cutting a 30-call suite from `~18 min` to `<2 min`), calibrated `Qwen/Qwen3.8-27B-FP8` against 20 hand-scored alerts across 4 worksheets, and ran position-swapped LLM-as-a-judge comparisons across v1, v2, and `v2_final` (`outputs/judge_qwen27b_*_summary.json`).
- **Results:** Switching to `Qwen/Qwen3.8-27B-FP8` lifted human agreement from `53.3%` (`8/15`) to **`90.0%` (`18/20`)** and cut washouts from `40.0%` (`18/45`) to **`15.6%` (`7/45`)**, catching both earlier factual misses. LLM-as-a-judge win rates: on v1/v2, `Qwen-27B` beat `Llama-3B` **`14–0`**, `Qwen-9B` beat `Llama-3B` **`13–1`**, `gpt-oss-120b` beat `Qwen-9B` **`12–1`**, and `Gemma-4-v2` beat `Llama-3B-v2` **`9–1`**; on `v2_final`, `Gemma-4` beat `Llama-3B` **`11–2`** and `gpt-oss-120b` **`8–4`**, while `Llama-3B` edged `gpt-oss-120b` **`6–5`**.

### 6. Web-Search Cloud LLMs Add Real Fixes & Root Causes (`Claude Sonnet 5.6 Med`) *(Priority: 9/10)* `[Verified by Testing]` `[Cited Research]`
- **Problem identified:** Early offline `Llama-3.2-3B` checklists gave generic package-level impact text with `0/15` CVE-specific root causes (Recall-Oriented Understudy for Gisting Evaluation [ROUGE-L] `0.136–0.172` against `Claude Sonnet 5.6 Med`; TruLens RAG Triad Answer Relevance `6/10`, Datta et al., TruEra 2023) and missed upstream fixes on `7/15` `NO_FIX_AVAILABLE` rows.
- **Impact:** Factory engineers need real exploit triggers, accurate upstream patch lines, and practical air-gapped workarounds rather than generic boilerplate.
- **Potential fix:** Bundle signed offline CVE summaries and upstream release lines in v2.0 so offline SLMs capture this domain depth without leaving the air gap.
- **Methodology:** I computed Term Frequency–Inverse Document Frequency (TF-IDF) cosine similarity and ran a manual row-by-row audit across all 15 CVEs against three web-search cloud LLMs (`outputs/websearch_semantic_analysis.json`).
- **Results:** Low text overlap reflected real added technical depth: **`Claude Sonnet 5.6 Med`** gave the strongest factory advice (**`0.0555`** cosine overlap, **`14/15`** distinct upstream fixes, **`14/15`** strict root causes, `1/15` follow-up advisory `GHSA-hmw2-7cc7-3qxx`—vs `0/15` fixes / `8/15` root causes for `Gemini Helium-Medium`, and `0/15` / `0/15` for `GPT-6 Luna`), naming practical offline controls (disabling Brotli encoding, HTTP/2 server push, `SSL_free_buffers`, XML document type definitions, and SQLite `FTS5`).

### 7. Consumer Laptop Benchmark: CPU vs. RTX 4050 CUDA *(Priority: 9/10)* `[Verified by Testing]`
- **Problem identified:** Server Xeon timings (`224` threads, `2.0 TiB` RAM) are far stronger than a typical UK small-factory computer.
- **Impact:** Without a consumer-hardware test, I could not prove how fast my offline SLM runs on an ordinary laptop with or without a GPU.
- **Potential fix:** Benchmark the exact `Llama-3.2-3B-Instruct-Q4_K_M.gguf` weights locally on both CPU (`-ngl 0`, `n_threads=8`) and an entry-level laptop GPU (`-ngl 99`).
- **Methodology:** I ran `src/benchmark_laptop.py` on Top-3 GraphRAG alerts (`n_ctx=2048`, `temperature=0.0`, `seed=42`) on an AMD Ryzen 7 7840HS + RTX 4050 (`outputs/laptop_benchmark.json`).
- **Results:** Laptop CPU averaged **`26.908 s`** (`6.102 s` TTFT, `13.68` gen tok/s, `3.767 GB` RAM, `0 MiB` VRAM delta—about `6.7 min` for Top-15), while the RTX 4050 cut mean latency **`5.5×`** to **`4.871 s`** (`0.345 s` TTFT [`17.7×` faster], `61.74` gen tok/s, `2.671 GB` RAM, `2,289 MiB` VRAM delta—about `73 s` for Top-15).

### 8. Offline SBOM Ingestion, Cycle-Safe Graph & `npm` Path Recovery *(Priority: 8/10)* `[Verified by Testing]`
- **Problem identified:** `syft` hash suffixes broke naive `bom-ref == purl` joins (`3/3` failed), mixed CVSS v2/v3 scores distorted severity (`zlib` `8.3 → 7.4`, `sqlite-libs` `8.5 → 7.8`), OS packages (`libc`, `busybox`) formed cycles, and `465` packages (`448/527` in `plc-gateway`) lacked declared dependency edges.
- **Impact:** Bad join keys drop real bugs, recursive Depth-First Search (DFS) hangs on cycles, and orphan islands either score `0.0` or flood the top queue with blunt fallback links.
- **Potential fix:** Pin CycloneDX 1.5 with enrichment off, strip Package URL (`purl`) query tags only after matching, prefer CVSS v3.x, traverse `G.reverse()` iteratively via `nx.single_source_shortest_path_length()`, infer `npm` `/node_modules/` edges, and attach remaining orphans safely via `fallback_container_membership`.
- **Methodology:** I implemented all guardrails in `src/01_collect_inputs.sh` and `src/02_graph_risk.py` and ran the `pytest` suite.
- **Results:** Verified exact 1-to-1 integrity (**`2,021`** `HAS_VULN` edges = `2,021` unique `(package, cve_id)` pairs), cut `plc-gateway`'s orphan ratio from **`0.8501` to `0.0095`** (`515` `inferred_npm_path` edges; total fallback edges dropped `465 → 22`; all `5/5` containers `ok_for_reachability`), with **`34/34`** `pytest` passing.

### 9. 8-Model CPU Screening & NUMA Socket Pinning *(Priority: 8/10)* `[Verified by Testing]` `[Personal Opinion]`
- **Problem identified:** Launching `12` parallel CPU workers saturated RAM bandwidth (`8.37 → 2.91 tok/s`, TTFT `33.9 → 179.9 s`), pointer-head models like `cisco-ai/lev-3b` cannot emit free-form JSON checklists, and 3B–4B models varied sharply on `NO_FIX_AVAILABLE` honesty and grammar leaks.
- **Impact:** I needed one fast, low-memory, rule-compliant CPU model and proof that memory bandwidth—not core count—limits offline CPU speed.
- **Potential fix:** Pin `1` model per Non-Uniform Memory Access (NUMA) node (`n_threads=16` each) and select the best text-only `Q4_K_M` model on honesty, leaks, latency, and RAM.
- **Methodology:** I generated `120` checklists across 8 quantised models (`n_ctx=2048`, `0` VRAM, all contexts `<500` tokens).
- **Results:** **`Llama-3.2-3B-Instruct`** matched `Gemma-4-E4B-it` on exact grounding (`15/15`), `NO_FIX` honesty (`7/7`), and `0` leaks while running **`3.7×` faster** (`15.0 s` vs `55.8 s`) on **half the RAM** (`3.69 GB` vs `7.37 GB`). `Qwen3-4B` had `0` leaks, proving `Qwen3.5-4B`'s `16` leaks were model-specific.

| Model (`Q4_K_M`, CPU `0` VRAM) | Exact | `NO_FIX` | Speculative | Leaks | Mean Lat (s) | Gen tok/s | Peak RAM (GB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Llama-3.2-3B-Instruct** *(NUMA 1)* | **15/15** | **7/7** | **0/15** | **0** | **15.0** | **19.17** | **3.69** |
| **Gemma-4-E4B-it** *(unpinned)* | 15/15 | **7/7** | 1/15 | 0 | 55.8 | 7.11 | 7.37 |
| **SmolLM3-3B** *(NUMA 1)* | 15/15 | 1/7 | 1/15 | 0 | **12.1** | **20.02** | **3.48** |
| **Qwen3-4B-Instruct-2507** *(NUMA 0)* | 15/15 | 1/7 | 4/15 | 0 | 15.7 | 16.36 | 4.57 |
| **Phi-4-Mini-Instruct** *(NUMA 0)* | 15/15 | 0/7 | 0/15 | 0 | 16.3 | 14.78 | 4.09 |
| **Ministral-3-3B-Instruct** *(NUMA 0)* | 13/15 | 0/7 | 12/15 | 0 | 17.3 | 18.12 | 3.90 |
| **IBM-Granite-4.0-Micro** *(NUMA 1)* | 15/15 | 1/7 | 8/15 | 0 | 18.3 | 19.09 | 3.80 |
| **Qwen3.5-4B** *(unpinned)* | 15/15 | 5/7 | 11/15 | 15/15 (`16`) | 57.7 | 7.95 | 4.33 |

### 10. Hardened Evaluation Gate Catches Hidden Model & Scanner Defects *(Priority: 8/10)* `[Verified by Testing]`
- **Problem identified:** Early checks missed dropped assets in `assets_grounded`, `"newest"` wording, `airgapped_mitigation` leaks, JSON-key leaks, and extra online commands (`yum`, `dnf`, `yarn add`, `go get`, `git clone https://`), while one upstream downgrade capped all models at `14/15` ORR.
- **Impact:** Loose checks inflated weak-model scores and blurred the line between model errors and upstream scanner bugs.
- **Potential fix:** Keep asset-recall checks, expanded prose/offline-command regexes, and separate System vs. Model-Only ORR active in `src/04_eval_harness.py` and `src/compute_orr.py`.
- **Methodology:** I applied all six audit upgrades, added `VCS` KEV `NDCG@10 = 0.2243`, cleaned unused imports across 4 scripts, and ran `tests/test_orr.py`.
- **Results:** Tightened checks caught real defects (`Mistral-7B` dropped to `14/15` Field Gate, v1 `Llama-3.2-3B` rose to `3` unsafe-latest flags, `Qwen3.5-4B` hit `15/15` JSON-key leaks), with `34/34` `pytest` passing.

### 11. Parameter Sensitivity Stability & Compact Context Sweep (`k=3 → 5`) *(Priority: 7/10)* `[Verified by Testing]`
- **Problem identified:** I needed to verify whether `R_prop` rankings hold up under different weights and whether larger context caps (`k=4, 5` / `8192` tokens) improve output quality.
- **Impact:** Brittle parameters would weaken trust in prioritisation, while oversized context windows waste CPU RAM.
- **Potential fix:** Keep `gamma=0.85, alpha=0.15` as stable defaults, fold offline KEV/EPSS feeds into v2.0, and raise default `MAX_CONTEXT_ASSETS` from `3` to `4` so small `3B` models never drop a 4th affected asset.
- **Methodology:** I ran a 4×5 parameter sweep (`gamma ∈ {0.60, 0.75, 0.85, 0.95}`, `alpha ∈ {0.0, 0.1, 0.15, 0.3, 0.5}`; `outputs/sensitivity_sweep.json`) and swept `MAX_CONTEXT_ASSETS` (`3 → 4 → 5`) on `Qwen3.8-27B-FP8` (`outputs/qwen38_ctx_sweep_summary.json`).
- **Results:** `R_prop` stayed highly stable across the full 4×5 grid (`Spearman 0.9553–1.0000`, `0` low-criticality alerts in `19/20` cells), while baseline KEV `NDCG@10 = 0.1776` (tying CVSS-only; `0.2583` at `alpha=0.0`) confirmed the value of adding offline KEV/EPSS feeds. On `Qwen3.8-27B-FP8`, `k=3` (`918.2` tok, `11.441 s`), `k=4` (`923.1` tok, `11.169 s`), and `k=5` (`923.1` tok, `11.183 s`) all scored `15/15` exact and `15/15` clean prose, proving `k=4` costs only ~`5` extra tokens.

### 12. Qwen3.5-9B Takes Top Overall Score on Updated `v2_final` Pipeline *(Logged: 2026-12-27)*
- **What we saw:** When re-run on the updated `v2_final` pipeline on the DGX B200 Graphics Processing Unit (GPU) via `vLLM` (`15.49 s` total wall time, `bfloat16`), `Qwen/Qwen3.5-9B` scored `11/15` (`73.3%`) on all 4 checks, `14/15` (`93.3%`) on exact local facts, `12/15` (`80.0%`) on clean wording, `15/15` (`100.0%`) on air-gap safety, `100.0%` unique advice, and `0.9619` faithfulness—beating every other model tested, including `Llama-3.2-3B-Instruct` (`10/15`), `Qwen3.8-27B-FP8` (`9/15`), and `openai/gpt-oss-120b` (`6/15`).
- **Why it matters:** A mid-sized 9B model gives the strongest balance of safety, accuracy, and clear repair steps, showing that strict Graph-Retrieval-Augmented Generation (GraphRAG) checks matter far more than jumping to a 120B model.
- **Decision / next step:** Keep the updated `Qwen3.5-9B` chart (`outputs/charts/report/gap_to_gold_9b.png`) alongside the `Llama-3.2-3B-Instruct` baseline chart in the report, and note clearly that this `v2_final` run used full-precision GPU serving rather than 4-bit quantised Central Processing Unit (CPU) inference.

### 13. Industry-Wide Framing, Frontier Web-Search Baseline, and `v2`-Only Results Tables *(Logged: 2026-12-28)*
- **What we saw:** Even with live web search turned ON and no local graph, frontier cloud Large Language Models (LLMs) scored `0/15` (`0.0%`) on exact local Software Bill of Materials (SBOM) facts and Operator-Ready Rate (ORR) (`Gemini Helium-Medium`: `0.3714` faithfulness, `GPT-6 Luna`: `0.2286`, `Claude Sonnet 5.6 Med`: `0.2095`), compared with `11/15` (`73.3%`, `0.9619` faithfulness) for offline `Qwen3.5-9B`.
- **Why it matters:** This proves that factory floor security cannot be solved by paying for bigger online models alone—the real industry gap is private local dependency context and automated offline safety checks.
- **Decision / next step:** Reframed the entire repository around this growing industrial edge security problem and production-readiness improvements, moved Key Results above `[Personal Opinion]` sections, added higher/lower-is-better metric directions plus a brief small-font metric guide, and limited the main results table to `v2_final` outputs (keeping `v1` mentions only when explaining challenges faced and how they were fixed).

### 14. Web Chat Model Declined Without Local Facts *(Logged: 2026-12-28)*
- **What we saw:** Given only the Common Vulnerabilities and Exposures (CVE) ID and package name for my current Top-15, `GPT-6 Luna` returned `INSUFFICIENT_INPUT` and completed `0/15` checklists (one run, strict prompt, web search meant to be on but no sign it was used; `outputs/frontier/gpt_web_attempt1.txt`).
- **Why it matters:** A strong online model could not fill in installed versions or affected factory machines without the local graph, which is the gap my project works on.
- **Decision / next step:** Run it once more with `UNKNOWN` allowed, so I can compare the quality of its advice with my offline model and report both runs.

### 15. My Fixes and Web-Search Fixes Are Each Better on Seven Alerts *(Logged: 2026-12-28)*
- **What we saw:** An LLM-as-a-judge check (Claude Opus 5.6, not blind, checked against official package lists) rated my fix better on `7/15` alerts, `GPT-6 Luna` with web search better on `7/15`, and neither on `1/15` (`outputs/frontier/gpt_web_manual_check.md`).
- **Why it matters:** My offline system names the exact package an engineer can install, but web search finds fixes in newer releases that my system reports as "no fix".
- **Decision / next step:** Add an offline copy of the Alpine security list, so I gain most of this without going online.

### 16. With My Graph, Frontier Models Give Better Advice *(Logged: 2026-12-28)*
- **What we saw:** On `8` alerts, `GPT-6 Luna` and `Gemini Helium` with my graph and web search on got the same `8/8` pass on all 4 checks as my 3B and 9B, but the `Qwen3.8-27B` judge preferred their advice text (`GPT-6 Luna` `8–0` and `7–1`, `Gemini Helium` `7–0` and `7–0` with `1` unclear each).
- **Why it matters:** The facts are the same, so the gap is in the advice.
- **Decision / next step:** Improve the advice prompt for my small models, and do not call these runs a gold standard, because both copied the false `11.0.0` Brotli fix from my graph.

### 17. Without My Graph, `GPT-6 Luna` Loses on the Full Checklist *(Logged: 2026-12-28)*
- **What we saw:** With web search but no graph, `GPT-6 Luna` lost `0–11` to my 3B and `3–10` to my 9B on full checklists (the rest were unclear), although the same `Qwen3.8-27B` judge preferred its advice text alone (`13–2` and `8–3`).
- **Why it matters:** General advice is not enough for a factory, because an engineer also needs the installed version and the affected machines, which only my graph supplies.
- **Decision / next step:** Lead the report with this result, and show the advice-only scores beside it so the comparison stays fair.

### 18. Safety Is the Biggest Gap for My Small Models *(Logged: 2026-12-28)*
- **What we saw:** On advice text, the `Qwen3.8-27B` judge marked my 3B and 9B safe in `38–50%` of judgements, against `94–100%` for the frontier models with my graph.
- **Why it matters:** Unsafe advice, such as rebooting a live gateway, could stop a production line.
- **Decision / next step:** Work on safety first when I improve the prompt, then check the same alerts by hand.

### 19. I Cannot Yet Say Whether Web Search Helps *(Logged: 2026-12-28)*
- **What we saw:** The frontier models with my graph were much larger than mine and also had web search on, and neither cited a web source.
- **Why it matters:** I cannot tell if their better advice comes from web search or from model size, and an air-gapped factory can only copy one of these.
- **Decision / next step:** Run the same graph prompt in `GPT-6 Luna` with web search off; if it scores about the same, the gap comes from model size.

### 20. The `27B` Passes Everything After the Fixes *(Logged: 2026-12-28)*
- **What we saw:** In the `v3` run, `Qwen3.8-27B` passed all 4 checks on `15/15`, `Llama-3.2-3B` on `10/15`, `Qwen3.5-9B` and `gpt-oss-120b` on `9/15`, and `Gemma-4-E4B` on `8/15`.
- **Why it matters:** My graph gives every model size the right facts, but clear "no fix" wording still needs a stronger model or a retry step.
- **Decision / next step:** Use the `27B` where a factory has a server, keep the `3B` for laptops, and add an automatic retry for "no fix" alerts.

### 21. The `v3` Judge Results Agree With Entries 16 to 18 *(Logged: 2026-12-28)*
- **What we saw:** On full checklists, `GPT-6 Luna` without my graph lost `0–13` to the 3B and `1–9` to the 9B, but with my graph it won `5–0` and `7–0` on `7` alerts.
- **Why it matters:** Local facts decide who wins, and once both sides have them, the larger online model writes better and safer advice.
- **Decision / next step:** Report both halves of this result together, and test `GPT-6 Luna` with web search off to find the cause.
