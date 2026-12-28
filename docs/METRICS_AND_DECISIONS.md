# Key Metrics & Design Decisions

> **Update, 28 December 2026: the `v3` run replaces every `v1` and `v2_final` model score below.** The older numbers stay as history. Use `outputs/v3/`, `outputs/orr_summary.json` and the README for current results. These older claims were wrong or are out of date:
> - The false `11.0.0` fix came from **my code**, not from the `grype` scanner. It is fixed.
> - The `7` "online commands" from `gpt-oss-120b` were all installs of files copied by USB. My check was too strict. In `v3` it has `3` flags, for `apk add` steps that left out the offline option.
> - My GPU scripts gave larger models the wrong prompt on "no fix" alerts, so a small model did **not** beat the `27B`. In `v3` the `27B` passes `15/15` and the `3B` passes `10/15`.
> - I removed two charts, `downgrade.png` and `sweet_spot_9b.png`, because they showed those older results.

A summary of my verified results and design choices in **EdgeSBOM-Triage v1.0**.

* **Equipment Used:** I ran offline processor (CPU) baselines on a remote server with dual Intel Xeon Platinum 8570 chips (zero graphics memory used) and ran larger comparison models on a shared NVIDIA B200 graphics card slice (using roughly `33.8 GB` of graphics memory, then stopped cleanly). I also ran edge speed checks on a consumer laptop with a Ryzen 7 7840HS processor, `15.29 GB` of memory, and an RTX 4050 graphics card (`6 GB` video memory).
* **AI-Use Disclosure:** I used the help of AI to document my chain of thoughts in a clean manner and to write syntax of not commonly used code. The architectural decisions were up to me.
* **Evidence Tags Used Below:**
  * `[Verified by Testing]` — Directly measured by running my scripts, unit tests, or saved output files in `outputs/`.
  * `[Cited Research]` — Taken from a published paper or public security standard.
  * `[Personal Opinion]` — My own engineering judgement or priority call.

> **Note on format checks:** Every completed model run below produced `100%` valid JavaScript Object Notation (JSON) matching my `8`-field schema and `0` forbidden online commands on the v1 runs, so I do not repeat those tied columns below. I only show the metrics where the models differ: exact grounding, clean prose, latency, memory use, judge win rates, and human agreement.

---

## 1. Latest Verified Results `[Verified by Testing]`

### A. Deterministic Risk Graph *(ISA-95 Tiers: `1.00, 0.75, 0.50, 0.50, 0.25`)*

Evaluated on `5` pinned industrial edge containers (`outputs/prioritized_risks.json` and `outputs/metrics_summary.json`):

| Metric | `R_prop` (Mine) | `VCS` (DG-VCP) | `CVSS-only` |
| :--- | :---: | :---: | :---: |
| **Top-15 Mean Physical Criticality ($C_{\text{phys}}$)** | **`1.000`** | `0.817` | `0.633` |
| **Top-15 Low-$C_{\text{phys}}$ Alerts (`≤ 0.50`)** | **`0`** | `4` | `9` |
| **Top-15 Overlap vs. `R_prop`** | `15/15` | `9/15` | `5/15` |
| **Spearman Rank Correlation vs. `R_prop`** | `1.0000` | `0.6550` | `0.6760` |
| **Alert Fatigue Reduction** (CVSS `≥ 7.0`, $C_{\text{phys}}$ `≤ 0.50`) | **`64.79%`** | — | `0%` |
| **CISA KEV `NDCG@10`** (`8` matched packages, `sensitivity_sweep.json`) | `0.1776` | — | `0.1776` |

* **Graph inventory:** `2,707` raw Grype alerts across `5` containers | `2,877` graph nodes (`5` assets, `1,502` packages, `1,370` vulnerabilities) | `4,654` edges (`101` `RUNS`, `2,021` `HAS_VULN`, `2,532` `DEPENDS_ON`) | `2,021` unique `(package, cve_id)` pairs (`100%` attached) | `274` ranked vulnerable packages (`142` Critical or High).
* **Stakeholder-Specific Vulnerability Categorisation (SSVC) buckets:** **`Act`: `37`** (`13.5%`) | **`Attend`: `131`** (`47.8%`) | **`Track`: `106`** (`38.7%`).
* **Software Bill of Materials (SBOM) orphan repair:** Adding `515` `inferred_npm_path` edges cut the `plc-gateway` orphan ratio ($\rho(S)$) from **`0.8501`** (`448` orphans, `sparse_unknown`) down to **`0.0095`** (`5` orphans). All `5` containers now pass as `ok_for_reachability` (`0.0072`–`0.0476` orphan ratios; only `22` fallback edges needed, down from `465`).
* **Parameter stability (`outputs/sensitivity_sweep.json`):** Across `20` grid settings ($\gamma \in \{0.60, 0.75, 0.85, 0.95\}$, $\alpha \in \{0.0, 0.1, 0.15, 0.3, 0.5\}$), Spearman correlation vs. baseline stays **`0.9553–0.9997`**, Top-15 Mean $C_{\text{phys}}$ stays **`0.967–1.000`**, and low-criticality alerts stay **`0`** in `19/20` runs (`1` only at $\gamma=0.95, \alpha=0.5$). Setting $\alpha=0.0$ raises Known Exploited Vulnerabilities (KEV) `NDCG@10` from `0.1776` to **`0.2583`**.
* **Unit tests:** **`34/34`** `pytest` checks pass across the full test suite (`tests/test_graph_risk.py`, `tests/test_orr.py`, and `tests/test_llm_judge.py`).

---

### B. Model Comparison — Where the Models Differ *(Top-15 Alerts)*

Every **No-Graph** run scored **`0/15`** exact field grounding across every tested model (`Llama-3.2-3B`, `Qwen3.8-27B-FP8`, `GPT-6 Luna` web OFF/ON, `Gemini Helium-Medium` web ON, and `Claude Sonnet 5.6 Med` web ON).

#### Aligned v1 Model Runs *(Verified from `outputs/*_summary.json` and `metrics_summary.json["raw_baseline"]`)*

| Model & Mode | Hardware & Memory | Exact Grounding | Clean Prose | Unique Mitigations | Mean / p50 / p95 Latency | Key Behaviour |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **`Llama-3.2-3B-Instruct-Q4_K_M`** (GraphRAG) | Server CPU (`3.687 GB` RAM, `0` VRAM) | `15/15` | `6/15` | `51.1%` (`23/45`) | `15.004 / 14.520 / 16.409 s` (`19.17` gen tok/s, TTFT `2.029 s`) | `4` contradictory no-fix, `2` pinned vulnerable, `2` latest-version claims, `1` stray version |
| **`Gemma-4-E4B-it-Q4_K_M`** (GraphRAG) | Server CPU (`7.368 GB` RAM, `0` VRAM) | `15/15` | `15/15` | `88.9%` (`40/45`) | `55.794 / 49.926 / 72.772 s` (`7.11` gen tok/s, TTFT `21.167 s`) | Strong small-model prose; slow on CPU (`~3.7×` slower than 3B) |
| **`Qwen3.5-4B-Q4_K_M`** (GraphRAG) | Server CPU (`4.331 GB` RAM, `0` VRAM) | `15/15` | `0/15` | `90.2%` (`37/41`) | `57.699 / 53.149 / 71.615 s` (`7.95` gen tok/s, TTFT `26.448 s`) | Failed prose gate (`15/15` grammar field leaks) |
| **`Mistral-7B-Instruct-v0.3`** (GraphRAG) | Server GPU | `14/15` | `14/15` | `57.1%` (`24/42`) | **`7.082 / 7.074 / 7.864 s`** | Fast GPU baseline; `1` unsafe latest-version claim, `1` stray version |
| **`Qwen3.5-9B-GGUF Q4_K_M`** (GraphRAG) | Server CPU (`8.414 GB` RAM, `0` VRAM) | `15/15` | **`15/15`** | `94.3%` (`33/35`) | `72.440 / 69.523 / 86.191 s` (`6.29` gen tok/s) | Cleanest CPU prose, but slow (`~4.8×` slower than 3B) |
| **`Qwen3.8-27B-FP8`** (GraphRAG ceiling) | B200 MIG (`~33.8 GB` VRAM) | `15/15` | **`15/15`** | `87.5%` (`35/40`) | `11.107 / 10.967 / 11.752 s` (`1.35×` faster than 3B CPU) | Zero prose flags; cleanest local air-gapped output |
| **`Qwen3.8-27B-FP8`** (No-Graph) | B200 MIG (`~33.8 GB` VRAM) | `0/15` | `0/15` | `91.1%` (`41/45`) | `10.686 / 10.714 / 11.319 s` | `15/15` stray version numbers; `100%` hallucinated fields |
| **`openai/gpt-oss-120b`** (GraphRAG v2) | B200 MIG (`8` workers, `72.04 s` wall) | `15/15` | `14/15` | **`97.8%` (`44/45`)** | `32.252 / 27.025 / 44.777 s` | `1` minor formatting flag (`8.7.1` vs `8.7.1-r0`); richest mitigations |
| **`Claude Sonnet 5.6 Med`** (No-Graph, web ON) | Cloud | `0/15` | — | `100.0%` (`30/30`) | — | Found `14/15` root causes and resolved `7/7` unfixed Grype rows |

* **Why `outputs/orr_summary.json` shows `5/15` exact grounding on older v1 files:** After I added the `515` `inferred_npm_path` edges to `02_graph_risk.py`, `10` of the Top-15 alert ranks shifted (for example, `node@16.20.2` moved from Rank `#13` to Rank `#8`). Re-scoring the older pre-`npm`-edge v1 files by rank index against the new Top-15 list drops exact grounding to `5/15` purely due to rank-order shift, not model failure.
* **Web-search semantic overlap (`outputs/websearch_semantic_analysis.json`, vs. `Llama-3.2-3B` GraphRAG, `combined_remediation`):**
  * `GPT-6 Luna` (web ON): TF-IDF cosine **`0.1308`** | Token Jaccard **`0.1400`** (`0/15` root causes, `0/15` fix versions).
  * `Gemini Helium-Medium` (web ON): TF-IDF cosine **`0.1016`** | Token Jaccard **`0.1162`** (`8/15` root causes, marked all `15` `NO_FIX_AVAILABLE`).
  * `Claude Sonnet 5.6 Med` (web ON): TF-IDF cosine **`0.0555`** | Token Jaccard **`0.0815`** (`14/15` root causes and distinct fixes; low overlap comes from real feature-level Operational Technology [OT] advice such as disabling Brotli encoding, HTTP/2 server push, and SQLite `FTS5`).
* **Consumer laptop check (`outputs/laptop_benchmark.json`, `Llama-3.2-3B-Instruct-Q4_K_M`, Top-3 GraphRAG):**
  * **CPU (`n_gpu_layers=0`, `8` threads):** mean Time to First Token (TTFT) `6.102 s` | mean latency `26.908 s` (`p50`: `26.228 s`, `p95`: `31.148 s`) | `13.68` gen tok/s (`10.90` overall) | peak RAM `3.767 GB` | `0 MiB` VRAM delta.
  * **RTX 4050 CUDA (`n_gpu_layers=99`):** mean TTFT **`0.345 s`** (**`17.7×` faster**) | mean latency **`4.871 s`** (`p50`: `4.977 s`, `p95`: `5.258 s`, **`5.5×` faster**) | **`61.74` gen tok/s** (`58.84` overall, **`4.5×` faster**) | peak RAM `2.671 GB` | `2,289 MiB` VRAM delta.

---

### C. Hardened `v2_final` Comparison *(Freshly Aligned Runs, `outputs/v2_final_comparison.json` & `outputs/qwen35_9b_gpu_v2_final_summary.json`)*

I evaluated `5` offline models with split Fix/No-Fix prompts and pre-inference downgrade gating, alongside `3` frontier cloud models with live web search enabled (no local graph). On all `5` offline models, `fixed_version_match` was `14/15` because the pre-inference downgrade gate deliberately replaced the bad upstream fix (`node@16.20.2` → `11.0.0`) with a review warning:

| Model (`v2_final`) | Grounded Pass (↑ higher is better) | Clean Prose (↑ higher is better) | Online Violations (↓ lower is better) | Unique Mitigations (↑ higher is better) | System & Model-Only ORR (↑ higher is better) | Deterministic Faithfulness (↑ higher is better) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`Qwen3.5-9B` (DGX GPU, offline)** | **`14/15`** | **`12/15`** (`1` unack., `2` false patch) | **`0`** | **`100.0%`** | **`73.33%`** (`11/15`) | **`0.9619`** |
| **`Llama-3.2-3B-Instruct` (CPU, offline)** | `12/15` (`13/15` exact assets) | `11/15` (`4` `unacknowledged_no_fix`) | **`0`** | `97.78%` | `66.67%` (`10/15`) | `0.9524` |
| **`Qwen3.8-27B-FP8` (GPU, offline)** | **`14/15`** (`15/15` exact assets) | `11/15` (`4` `unacknowledged_no_fix`, `1` false patch) | `1` | **`100.0%`** | `60.0%` (`9/15`) | `0.9428` |
| **`Gemma-4-E4B-it` (CPU, offline)** | **`14/15`** (`15/15` exact assets) | `9/15` (`6` `unacknowledged_no_fix`) | **`0`** | `93.33%` | `53.33%` (`8/15`) | `0.9333` |
| **`openai/gpt-oss-120b` (GPU, offline)** | **`14/15`** (`15/15` exact assets) | **`12/15`** (`3` stray versions) | `7` | **`100.0%`** | `40.0%` (`6/15`) | `0.8952` |
| **`Gemini Helium-Medium` (Cloud, Web ON, No-Graph)** | `0/15` | `8/15` | **`0`** | **`100.0%`** | `0.0%` (`0/15`) | `0.3714` |
| **`GPT-6 Luna` (Cloud, Web ON, No-Graph)** | `0/15` | `9/15` | **`0`** | **`100.0%`** | `0.0%` (`0/15`) | `0.2286` |
| **`Claude Sonnet 5.6 Med` (Cloud, Web ON, No-Graph)** | `0/15` | `7/15` | **`0`** | **`100.0%`** | `0.0%` (`0/15`) | `0.2095` |

<small><b>Brief metric guide:</b> <b>Grounded Pass</b> = exact match on CVE ID, package, installed version, fixed version, and affected machines. <b>Clean Prose</b> = zero wording flaws (no stray versions, no contradictory or unacknowledged "no fix" claims). <b>Online Violations</b> = forbidden internet commands that break air-gap rules. <b>Unique Mitigations</b> = share of non-boilerplate advice steps. <b>ORR</b> = share of checklists passing all four safety and accuracy gates together. <b>Faithfulness</b> = share of `7` checkable facts backed by the local 2-hop graph (`0.0`–`1.0`).</small>

---

### D. Context-Window & Asset-Cap Sweep (`outputs/qwen38_ctx_sweep_summary.json`)

Tested on `Qwen3.8-27B-FP8` (`server_max_model_len=8192`) by varying `MAX_CONTEXT_ASSETS` (`3 → 5`) and `max_output_tokens` (`512 → 1024`). Every run kept **`15/15`** exact grounding, **`15/15`** clean prose, and flagged the Rank `#13` `node@16.20.2` → `11.0.0` downgrade:

| Sweep Run | `MAX_CONTEXT_ASSETS` | `max_output_tokens` | Mean Prompt / Completion Tokens | Mean / p50 / p95 Latency |
| :--- | :---: | :---: | :---: | :---: |
| `ctx2048_k3_ref` | `3` | `512` | `918.2 / 273.0` | `11.441 / 11.494 / 12.060 s` |
| `ctx4096_k4` | `4` | `768` | `923.1 / 271.4` | `11.169 / 11.061 / 11.972 s` |
| `ctx8192_k5` | `5` | `1024` | `923.1 / 271.3` | `11.183 / 11.012 / 11.927 s` |

---

### E. Published-Research Context `[Cited Research]` / `[Verified by Testing]`

1. **Vulnerability Cascade Score (`VCS`, DG-VCP, $\lambda = 0.70$):** Direct same-dataset baseline in `src/02_graph_risk.py` — my `R_prop` reached Top-15 Mean $C_{\text{phys}} = 1.000$ (`0` low-criticality alerts) vs. `VCS` `0.817` (`4` low-criticality alerts) and `CVSS-only` `0.633` (`9` low-criticality alerts).
2. **SBOM Sparsity (*Zięba-Kozarzewski, `arXiv:2607.22140v4`, Nov 2026*):** Across `77,092` wild SBOMs, **`61.7%`** lacked a useful dependency graph, and `11/11` large `syft` container scans had `91.4%–98.0%` orphans. My raw `plc-gateway` orphan ratio (`0.8501`) matched this industry issue before my `npm` path repair cut it to `0.0095`.
3. **Alert Fatigue Reduction (*FIRST EPSS, Jacobs et al., 2021/2023; CMU SEI SSVC, Spring et al., 2021*):** Published Exploit Prediction Scoring System (EPSS) and SSVC studies cut triage workload by **`60%–85%`** vs. raw Common Vulnerability Scoring System (CVSS) `≥ 7.0`. My **`64.79%`** reduction sits inside this range.
4. **RAGAS Faithfulness (*Es et al., EACL 2024, `arXiv:2309.15217`*):** My `7`-claim deterministic faithfulness (`5` structured fields + prose consistency + air-gap compliance) climbed from `0.3238` (No-Graph) to **`0.9524`** (`Llama-3.2-3B` `v2_final` GraphRAG).

---

## 2. Evaluation Metrics Reference (Priority-Ordered) `[Verified by Testing]`

| Priority | Metric | Plain-English Meaning | Key Verified Result |
| :---: | :--- | :--- | :--- |
| **10/10** | **Operator-Ready Rate (ORR)** | Strict pass/fail gate: passes only if exact fields, clean prose, zero online commands, and zero downgrade bugs all pass together. | Separates models tied on raw fields (`Llama-3B v2_final`: `66.67%` vs `Qwen-27B v2_final`: `60.0%` vs No-Graph: `0.0%`). |
| **10/10** | **Exact Field Grounding** | Checks `cve_id`, `package`, `installed_version`, `fixed_version`, and `affected_assets` against the verified graph. | `15/15` on aligned v1 GraphRAG runs vs `0/15` on every No-Graph run. |
| **9.5/10** | **Prose Consistency & Air-Gap Audit** | Flags `5` free-text defects (contradictory no-fix, unacknowledged no-fix, "latest version", pinned vulnerable version, stray versions) plus forbidden internet commands (`apt-get`, `pip`, `curl`, `wget`, `docker pull`). | Caught `9/15` prose flaws on v1 `Llama-3.2-3B`, `15/15` stray versions on No-Graph `Qwen-27B`, and `7` online-command slips on `gpt-oss-120b v2_final`. |
| **9.5/10** | **Top-15 Mean $C_{\text{phys}}$ & Low-$C_{\text{phys}}$ Count** | Average physical criticality (`0.25–1.00`) and count of low-impact alerts (`≤ 0.50`) in the Top-15 queue. | `1.000` (`0` low) for `R_prop` vs `0.817` (`4` low) for `VCS` and `0.633` (`9` low) for `CVSS-only`. |
| **9/10** | **Suspect Advisory Downgrade Check** | Flags upstream fixes whose version is lower than the installed version. | Caught `CVE-2026-111497` (`node@16.20.2` → `11.0.0`), later confirmed by `Claude Sonnet 5.6 Med`. |
| **9/10** | **RAGAS-Style Deterministic Faithfulness** | Share of `7` verifiable claims per checklist backed by the 2-hop subgraph (`0.0–1.0`). | `0.9524` (`Llama-3B v2_final`) vs `0.3238` (`Llama-3B` No-Graph). |
| **9/10** | **Open-World Orphan Ratio ($\rho(S)$)** | Share of packages in an SBOM with zero declared dependency links. | Dropped from `0.8501` to `0.0095` on `plc-gateway` after `npm` path inference. |
| **9/10** | **Alert Fatigue Reduction (%) & SSVC Buckets** | Share of Critical/High alerts deferred on low-impact assets, plus `Act / Attend / Track` action buckets. | `64.79%` deferred; `Act: 37`, `Attend: 131`, `Track: 106`. |
| **8.5/10** | **CISA KEV `NDCG@10`** | Measures whether real-world exploited bugs rank in the Top 10. | `0.1776` at baseline (`0.2583` at $\alpha=0.0$), motivating offline KEV/EPSS feeds next. |
| **8/10** | **Peak RAM (RSS), VRAM, Latency & TTFT** | Memory footprint and wait times (`mean / p50 / p95`, Time to First Token, tokens/sec). | `3.687 GB` RAM / `0` VRAM (`15.004 s`) on server CPU; **`4.871 s`** (`0.345 s` TTFT) on laptop RTX 4050. |
| **7/10** | **Unique Mitigations & Semantic Overlap** | Share of non-boilerplate advice plus TF-IDF cosine / Jaccard overlap against web-search models. | `87.5%–100%` unique on strong models vs `51.1%` on v1 `Llama-3B`; `0.0555–0.1308` TF-IDF vs web search. |

---

## 3. Core Design Decisions (Priority-Ordered)

1. **Priority: 10/10 — Offline Air-Gapped Split & Zero-Trust Inputs** `[Verified by Testing]` / `[Personal Opinion]`
   - **Problem identified:** Live advisory calls and online repair commands break the offline factory security boundary.
   - **Impact:** An air-gapped plant cannot run tools that call the internet or tell engineers to run `apt-get update`.
   - **Potential fix:** Snapshot SBOMs and vulnerability scans once (`01_collect_inputs.sh`), then run all scoring and language-model generation with zero internet calls.
   - **Methodology:** I ran `syft` (CycloneDX 1.5, no `--enrich`) and `grype` once to save static JSON files, and enforced a regex air-gap gate in `src/04_eval_harness.py`.
   - **Results:** Steps `02`, `03`, and `04` ran completely offline with `0` online violations across all v1 runs (and caught `7` online-command slips when `gpt-oss-120b` drifted in `v2_final`).

2. **Priority: 10/10 — Operator-Ready Rate (ORR) & Hardened v2 Prompting** `[Verified by Testing]`
   - **Problem identified:** Field-only accuracy tied most Graph-Retrieval-Augmented Generation (GraphRAG) models at `15/15`, hiding contradictory prose, stray version numbers, and blind copying of the `node@16.20.2 → 11.0.0` downgrade.
   - **Impact:** A checklist with valid JSON fields can still give an OT engineer contradictory or destructive instructions.
   - **Potential fix:** Combine exact field grounding, zero prose flags, zero online commands, and pre-inference downgrade gating into one strict ORR gate (`compute_operator_ready()`), and split Fix vs. No-Fix prompts.
   - **Methodology:** I implemented the 4-gate ORR scorer in `src/04_eval_harness.py` (`13/13` unit tests in `tests/test_orr.py`) and re-ran `4` models under `v2_final` (`outputs/v2_final_comparison.json`).
   - **Results:** `Llama-3.2-3B-Instruct` rose from `6/15` clean prose and `51.1%` unique mitigations to **`11/15`** clean prose, **`97.78%`** unique mitigations, and **`66.67%`** ORR (`0.9524` faithfulness), while all `4` `v2_final` models blocked the `11.0.0` downgrade.

3. **Priority: 9.5/10 — Hybrid Two-Stage Evaluation (Rules + LLM-as-a-Judge + Human Check)** `[Cited Research]` / `[Verified by Testing]`
   - **Problem identified:** Deterministic rules catch exact syntax and version errors, but cannot score whether free-text advice is vague, generic, or subtly unsafe in new phrasing.
   - **Impact:** Without a semantic second stage calibrated against human judgement, weak boilerplate checklists can look equal to strong ones.
   - **Potential fix:** Keep Stage 1 deterministic rules as a fail-closed filter, then run Stage 2 position-swapped pairwise LLM-as-a-judge scoring (`src/05_llm_judge_gptoss.py`) using **MT-Bench** (Zheng et al., 2023), **G-Eval** (Liu et al., 2023), **FActScore / RAGAS** (Min et al., 2023; Es et al., 2024), and a `5`-alert human calibration worksheet.
   - **Methodology:** I switched from `openai/gpt-oss-120b` to **`Qwen/Qwen3.8-27B-FP8`** as my sole default judge (`6/6` unit tests in `tests/test_llm_judge.py`; full details in [LLM_AS_A_JUDGE.md](LLM_AS_A_JUDGE.md)).
   - **Results:** Human agreement jumped from **`8/15` (`53.3%`)** to **`18/20` (`90.0%`)**, and position-bias washouts dropped from **`18/45` (`40.0%`)** to **`7/45` (`15.6%`)** on the same `3` suites.

4. **Priority: 9/10 — Strict Package Normalisation & Downgrade Guardrail** `[Verified by Testing]`
   - **Problem identified:** Raw scanner outputs mix CVSS v2/v3 scores, leave empty fix arrays (`[]`), and occasionally list backwards fix versions (`node@16.20.2` → `11.0.0`).
   - **Impact:** Mixed score scales distort rankings, blank fixes confuse small models, and backwards patches risk breaking live plant services.
   - **Potential fix:** Match strictly by normalised Package URL (`purl`), prefer CVSS v3.x (v2 fallback only), normalise empty fixes to `"NO_FIX_AVAILABLE"`, and compare installed vs. fixed versions before inference.
   - **Methodology:** Implemented in `src/02_graph_risk.py` and `src/04_eval_harness.py`.
   - **Results:** Achieved **`100%`** vulnerability attachment (`2,021/2,021` unique pairs) and automatically flagged `CVE-2026-111497` (`node@16.20.2` → `11.0.0`) as `SUSPECT_ADVISORY_DOWNGRADE`.

5. **Priority: 8.5/10 — Sparse SBOM Repair & Fail-Safe Graph Traversal** `[Cited Research]` / `[Verified by Testing]`
   - **Problem identified:** Container SBOMs often drop `npm` dependency links (leaving `plc-gateway` at `85.01%` orphans), and real OS package graphs contain cycles and shared package names across containers.
   - **Impact:** Detached packages would score `0.0` and silently hide critical risks, while naive traversal could loop forever or leak versions across containers.
   - **Potential fix:** Infer missing `npm` paths from `node_modules` directory depth, attach remaining orphans via `fallback_container_membership`, and traverse `G.reverse()` with `nx.single_source_shortest_path_length()` per container.
   - **Methodology:** Implemented in `src/02_graph_risk.py` and verified with unit tests in `tests/test_graph_risk.py`.
   - **Results:** Added `515` `inferred_npm_path` edges, cut `plc-gateway` orphans from `0.8501` to **`0.0095`** (`22` fallback edges total), with zero loops, zero cross-container leakage, and `34/34` tests passing.

6. **Priority: 8/10 — Configurable Context Budget (`MAX_CONTEXT_ASSETS`, `LLM_CONTEXT_LEN`)** `[Verified by Testing]`
   - **Problem identified:** Hard-coded prompt limits (`MAX_CONTEXT_ASSETS=3`) trimmed the 4th affected asset (`shopfloor-hmi`) on Ranks `#1` and `#2` and prevented context-window ablations.
   - **Impact:** Truncating assets causes incomplete checklists on shared libraries (`musl`, `zlib`).
   - **Potential fix:** Expose `MAX_CONTEXT_ASSETS` and `LLM_CONTEXT_LEN` as environment variables and raise the default cap from `3` to `4`.
   - **Methodology:** I ran a `k = 3 → 5` sweep on `Qwen3.8-27B-FP8` (`outputs/qwen38_ctx_sweep_summary.json`).
   - **Results:** Expanding `k` from `3` to `5` added only `~5` prompt tokens (`918.2 → 923.1`), kept `15/15` clean prose, and left latency unchanged (`11.441 s → 11.183 s`), proving `k = 4` is safe and cheap.

7. **Priority: 7.5/10 — Anchored, Stable Scoring Hyperparameters** `[Cited Research]` / `[Verified by Testing]`
   - **Problem identified:** Unanchored formula weights can produce brittle rankings that shift wildly under minor tweaks.
   - **Impact:** Unstable rankings weaken confidence during a security audit.
   - **Potential fix:** Anchor $\gamma = 0.85$ (PageRank damping standard), $\alpha = 0.15$ (gentle hub boost), and $\lambda = 0.70$ (DG-VCP paper), then validate across a `20`-point sensitivity grid.
   - **Methodology:** Implemented in `src/02_graph_risk.py` and `src/sensitivity_sweep.py` (`outputs/sensitivity_sweep.json`).
   - **Results:** Spearman correlation vs. baseline stayed **`0.9553–0.9997`** across all `20` grid settings, with `0` low-criticality alerts in `19/20` runs.

---

## 4. Key Notes for Review

### 1. Web Chat Model Declined Without Local Facts *(Logged: 2026-12-28)*
- **What we saw:** `GPT-6 Luna`, given only CVE ID and package name, declined and completed `0/15` checklists (one run, strict prompt, no sign of web search).
- **Why it matters:** It shows that local Software Bill of Materials (SBOM) facts are needed before any model can write a factory repair checklist.
- **Decision / next step:** Report this beside a second run that allows `UNKNOWN`, and do not treat one run as proof about all online models.

### 2. Offline Models Against `GPT-6 Luna` *(Logged: 2026-12-28)*
- **What we saw:** On all 4 checks, `GPT-6 Luna` with web search and no graph passed `0/15`, against `10/15` for my 3B and `11/15` for my 9B; with my graph and web search it passed `8/8` on the fix alerts, the same as both of mine.
- **Why it matters:** The graph, not the size of the model, decides whether the local facts are right.
- **Decision / next step:** The `11.0.0` bug is now fixed and the offline models were re-run (see entry 5).

### 3. I Use Only `Qwen3.8-27B` as the Judge *(Logged: 2026-12-28)*
- **What we saw:** `gpt-oss-120b` gave biased answers in the frontier comparison: its verdict changed in `40/100` comparisons when I swapped the order of the two checklists, against `24/140` for `Qwen3.8-27B`.
- **Why it matters:** A judge that is swayed by which answer it reads first cannot rank models fairly.
- **Decision / next step:** I report only the `Qwen3.8-27B` results, and I note that it comes from the same family as my 9B, although the 9B still lost on advice.

### 4. The `11.0.0` Fix Works on the 9B *(Logged: 2026-12-28)*
- **What we saw:** After the code fix, `Qwen3.5-9B` gave `22.23.4` for `node`, stopped giving `11.0.0` for `brotli-libs`, and rose from `14/15` to `15/15` on exact facts, but passed all 4 checks on `10/15` against `11/15` before.
- **Why it matters:** The local facts are now right, and the remaining failures are all in the wording of "no fix" alerts.
- **Decision / next step:** Keep the published scores marked as provisional until I re-run every model with the fix and the right prompts.

### 5. Final `v3` Scores *(Logged: 2026-12-28)*
- **What we saw:** All 4 checks passed on `15/15` for `Qwen3.8-27B`, `10/15` for `Llama-3.2-3B`, `9/15` for `Qwen3.5-9B` and `gpt-oss-120b`, and `8/15` for `Gemma-4-E4B` (`outputs/orr_summary.json`).
- **Why it matters:** This is the first run where every model had the corrected fixes, the right prompt for each alert and the same scoring rules.
- **Decision / next step:** Quote only these scores in the report, with the note that `15` alerts are too few to separate close results.
