# EdgeSBOM-Triage

**Offline Cyber-Physical Risk Graph and Air-Gapped Small Language Model (SLM) Triage for Industrial Edge Containers**

Modern factories run small computers on the shop floor that rely on hundreds of software packages. Security scanners flag thousands of alerts, but they do not say which machine matters most—and factory networks cannot send private software lists to online Artificial Intelligence (AI) tools. I built **EdgeSBOM-Triage** to work on this problem. It is a small working prototype that covers **5 pinned industrial edge containers** (`Node-RED`, `Mosquitto`, `Ultralytics`, `InfluxDB`, `Grafana`). It turns static `syft` and `grype` snapshots into a unit-tested `NetworkX` cyber-physical risk graph, writes offline repair checklists locally, compares them against Graphics Processing Unit (GPU) and online frontier Large Language Models (LLMs), and checks every output with rule-based safety gates and an LLM-as-a-judge.

## Equipment Used

- **Server Central Processing Unit (CPU):** Dual-socket Intel Xeon server processor (used for all air-gapped SLM runs with `0` GPU memory).
- **Server GPU:** Shared NVIDIA B200 GPU slice (used only for the `9B`, `27B`, and `120B` comparison runs and LLM-as-a-judge scoring; stopped cleanly afterwards).
- **Consumer Laptop:** Ryzen 7 laptop (`15.29 GB` Random Access Memory [RAM], RTX 4050 with `6,141 MiB` GPU memory) used to test local shop-floor speed.

## AI-Use Disclosure & Evidence Labels

- **AI-Use Disclosure:** I used the help of AI to document my chain of thoughts in a clean manner and to write syntax of not commonly used code. The architectural decisions were up to me.
- **Evidence Labels:**
  - `[Verified by Testing]` — measured directly from my saved outputs in `outputs/*.json`.
  - `[Cited Research]` — drawn from published papers or external industrial standards.
  - `[Personal Opinion]` — my own engineering judgement, scope boundary, or production roadmap.

---

## Key Results Comparison `[Verified by Testing]`

**Sample-size note (`n = 15`):** All checklist metrics below are measured on the Top-15 prioritised Common Vulnerabilities and Exposures (CVE) alerts, where a single alert changes a score by `6.7` percentage points. I report exact fractions (`k/15`) alongside percentages and treat `n = 15` as a feasibility baseline rather than a full statistical benchmark.

### 1. Final Model Comparison (`v2_final` Pipeline, `n = 15`)

Sources: `outputs/v2_final_comparison.json`, `outputs/qwen35_9b_gpu_v2_final_summary.json`, and `outputs/orr_summary.json` (plus frontier web-search runs evaluated directly with `src/04_eval_harness.py` in `improved` mode).

| Model & Setup | Schema Valid (↑ higher is better) | Exact Local Facts (↑ higher is better) | Clean Plain-English Text (↑ higher is better) | Online-Command Violations (↓ lower is better) | Unique Advice (↑ higher is better) | All 4 Checks Passed / ORR (↑ higher is better) | Faithfulness (↑ higher is better) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`Qwen3.5-9B`** *(DGX GPU, offline)* | `15/15` (`100.0%`) | **`14/15` (`93.3%`)** | **`12/15` (`80.0%`)** | **`0/15`** | **`100.0%`** | **`11/15` (`73.3%`)** | **`0.9619`** |
| **`Llama-3.2-3B-Instruct-Q4_K_M`** *(CPU, offline)* | `15/15` (`100.0%`) | `12/15` (`80.0%`) | `11/15` (`73.3%`) | **`0/15`** | `97.8%` | `10/15` (`66.7%`) | `0.9524` |
| **`Qwen3.8-27B-FP8`** *(DGX GPU, offline)* | `15/15` (`100.0%`) | **`14/15` (`93.3%`)** | `11/15` (`73.3%`) | `1/15` | **`100.0%`** | `9/15` (`60.0%`) | `0.9428` |
| **`Gemma-4-E4B-it-Q4_K_M`** *(CPU, offline)* | `15/15` (`100.0%`) | **`14/15` (`93.3%`)** | `9/15` (`60.0%`) | **`0/15`** | `93.3%` | `8/15` (`53.3%`) | `0.9333` |
| **`openai/gpt-oss-120b`** *(DGX GPU, offline)* | `15/15` (`100.0%`) | **`14/15` (`93.3%`)** | **`12/15` (`80.0%`)** | `7/15` | **`100.0%`** | `6/15` (`40.0%`) | `0.8952` |
| **`Gemini Helium-Medium`** *(Cloud, No-Graph, Web ON)* | `15/15` (`100.0%`) | `0/15` (`0.0%`) | `8/15` (`53.3%`) | **`0/15`** | **`100.0%`** | `0/15` (`0.0%`) | `0.3714` |
| **`GPT-6 Luna`** *(Cloud, No-Graph, Web ON)* | `0/15` (`0.0%`) | `0/15` (`0.0%`) | `9/15` (`60.0%`) | **`0/15`** | **`100.0%`** | `0/15` (`0.0%`) | `0.2286` |
| **`Claude Sonnet 5.6 Med`** *(Cloud, No-Graph, Web ON)* | `0/15` (`0.0%`) | `0/15` (`0.0%`) | `7/15` (`46.7%`) | **`0/15`** | **`100.0%`** | `0/15` (`0.0%`) | `0.2095` |

**Brief metric guide:**

- **Schema Valid:** the output has all the required JavaScript Object Notation (JSON) fields. GPT and Claude score `0/15` because they answered `"UNKNOWN"` or left the asset list empty, which my strict `min_length=1` rule rejects.
- **Exact Local Facts:** CVE ID, package, installed version, fixed version and affected factory machines all match the local Software Bill of Materials (SBOM) map exactly.
- **Clean Plain-English Text:** no wording faults (no stray version numbers, no contradictory "no fix" claims, no unsafe "latest version" advice).
- **Online-Command Violations:** number of internet commands (such as `apt-get`, `pip`, `curl`, `wget` or `docker pull`) that break air-gapped factory rules.
- **Unique Advice:** share of mitigation steps written for that alert instead of repeated boilerplate.
- **All 4 Checks Passed / Operator-Ready Rate (ORR):** share of checklists that pass exact facts, clean text, zero online commands and the version-downgrade check all at once.
- **Faithfulness:** share of `7` checkable facts per checklist that the local 2-hop graph supports (`0.0`–`1.0`).

- **Why online frontier models still scored `0/15` on local facts:** Even with live web search turned ON, `Gemini Helium-Medium`, `GPT-6 Luna`, and `Claude Sonnet 5.6 Med` cannot know which private software packages sit inside an isolated factory computer.
- **Where web search helped:** `Claude Sonnet 5.6 Med` (`outputs/websearch_semantic_analysis.json`, cosine `0.0555` vs local `Llama-3.2-3B`) found **`14/15`** real upstream/branch fix versions and replaced `grype`'s suspect `11.0.0` downgrade on `node@16.20.2` (`CVE-2026-111497`) with real fixes (`22.23.4`, `24.22.1`, or `26.12.1`). Its cosine score is low because its advice was more detailed, not worse. `GPT-6 Luna` (cosine `0.1308`) and `Gemini Helium-Medium` (cosine `0.1016`) found `0/15` non-sentinel fixes.
- **Speed & memory snapshot:**
  - `Qwen3.5-9B` (DGX B200 GPU, `bfloat16`, `vLLM`): **`15.49 s`** total wall time (`7.489 s` mean latency, `8` concurrent workers).
  - `Llama-3.2-3B-Instruct` (Xeon CPU): `15.004 s` mean, `3.687 GB` RAM, `0` GPU memory.
  - `Llama-3.2-3B-Instruct` (Consumer Laptop, `n = 3`): **`4.871 s`** mean on RTX 4050 (`2,289 MiB` GPU memory delta, `0.345 s` Time to First Token [TTFT]) vs **`26.908 s`** mean on Ryzen 7 CPU (`3.767 GB` RAM, `6.102 s` TTFT) — a **`5.5×`** speedup.
  - `Qwen3.8-27B-FP8` (DGX GPU): `11.107 s` mean, `~33.8 GB` GPU memory.
  - `openai/gpt-oss-120b` (DGX GPU, `max_tokens=2048`, `8` workers): `32.252 s` mean (`72.04 s` wall time).
- **Changing the context size (`Qwen3.8-27B-FP8`):** Expanding context across `k = 3` (`918.2` prompt tokens, `11.441 s`), `k = 4` (`923.1` tokens, `11.169 s`), and `k = 5` (`923.1` tokens, `11.183 s`) kept `15/15` exact grounding and `15/15` clean prose unchanged (`outputs/qwen38_ctx_sweep_summary.json`).

### 2. LLM-as-a-Judge & Risk Graph Highlights `[Verified by Testing]` / `[Cited Research]`

- **Position-swapped LLM-as-a-judge (`Qwen3.8-27B-FP8`):** Calibrated at **`18/20` (`90.0%`)** human agreement (`outputs/judge_qwen27b_*_summary.json`). On `v2_final` pairs, `Gemma-4-E4B-it` beat `Llama-3.2-3B` **`11–2`** (`2` inconsistent ties) and beat `gpt-oss-120b` **`8–4`** (`3` inconsistent ties), while `Llama-3.2-3B` edged `gpt-oss-120b` **`6–5`** (`4` inconsistent ties). *(Disclosure: following MT-Bench literature `[Cited Research]`, calibration used a single author [`n = 20`] where skewed labels pushed Cohen's Kappa [$\kappa$] to `0.0000` despite `90.0%` raw agreement.)*
- **Alert noise reduction:** **`64.79%`** reduction (`92/142` Critical/High packages on low-criticality assets $C_{\text{phys}} \le 0.50$). Top-15 mean $C_{\text{phys}}$: **`1.000`** (`R_prop`) and **`0.817`** (`VCS`) vs **`0.633`** (Common Vulnerability Scoring System [CVSS]-only). Low-criticality alerts in Top-15: **`0`** (`R_prop`) vs **`4`** (`VCS`) vs **`9`** (`CVSS-only`). Stakeholder-Specific Vulnerability Categorisation (`SSVC`) buckets across all `274` vulnerable packages: `Act: 37`, `Attend: 131`, `Track: 106`.
- **Exploit-feed check (Known Exploited Vulnerabilities [KEV]):** Across `8` matched KEV packages in my local snapshot (`outputs/sensitivity_sweep.json`), baseline `R_prop` ($\gamma=0.85, \alpha=0.15$) matched `CVSS-only` at Normalised Discounted Cumulative Gain (`NDCG@10`) `= 0.1776` (`Precision@10 = 0.20`, `Recall@10 = 0.25`), while dropping the hub penalty ($\alpha=0.0$) raised `NDCG@10` to **`0.2583`**.
- **Downgrade catch:** My deterministic version-order audit flagged `CVE-2026-111497` (`node@16.20.2` → `11.0.0`) as `SUSPECT_ADVISORY_DOWNGRADE` before any model wrote advice.
- **Artefacts:** [hallucination_audit_log.md](outputs/sample_checklists/hallucination_audit_log.md), [alert_triage_shift.png](outputs/charts/alert_triage_shift.png), and [hallucination_comparison.png](outputs/charts/hallucination_comparison.png).

### 3. Challenges I Faced & How I Improved Them (`v1` → `v2_final`) `[Verified by Testing]`

| Problem I Hit in `v1` | Why It Happened | What I Did | Result |
| :--- | :--- | :--- | :--- |
| **Models made up versions and machine names (`0/15` exact facts)** | They had no data about my containers, so even the `27B` and online models guessed | I gave each model a small piece of my graph around the alert (GraphRAG, under `500` tokens) | Exact facts went from **`0/15` to `14/15`** (`v2_final` GPU models; `12/15` for `3B` on CPU) |
| **Most `plc-gateway` packages had no links (`85.01%` orphans)** | The `syft` scan left out the links between `npm` packages | I rebuilt `515` links from the `/node_modules/` folder paths | Unlinked packages fell from **`0.8501` to `0.0095`**, and all 5 containers became usable |
| **Advice repeated itself and said "no fix" badly (`51.1%` unique advice on `3B`)** | My one prompt mixed both cases and had an example version (`1.2.1`) that small models copied | I wrote one prompt for "fix exists", one for "no fix", and removed the example | `Llama-3.2-3B` unique advice rose from **`51.1%` to `97.8%`**, and it passed all checks on **`10/15` (`66.7%`)** |
| **Every model copied a wrong "fix" (`node 16.20.2 → 11.0.0`)** | The scanner (`grype`) listed an older version as the fix for `CVE-2026-111497` | I added a version check, `check_fix_version_order()`, that runs before the model | No model advised the downgrade after that |
| **Large models still suggested internet commands (`7/15` on `120B`)** | A bigger model does not automatically follow offline rules | I added a fixed rule that blocks online commands (`ONLINE_COMMAND_PATTERNS`) | It caught **`7/15`** unsafe answers from `openai/gpt-oss-120b` and **`1/15`** from `Qwen3.8-27B-FP8` |

---

## Architecture Overview

| Stage | File(s) | What I Built | Evidence Type |
| :--- | :--- | :--- | :---: |
| **Domain Model** | `data/asset_profiles.json` | I picked 5 edge containers and gave each a score for how much its machine matters, based on the ISA-95 factory levels ($C_{\text{phys}}$ from `0.25` to `1.00`). I also set two scoring settings ($\gamma = 0.85$, $\alpha = 0.15$). | `[Personal Opinion]` / `[Cited Research]` |
| **Step 1: Input Snapshot** *(Online once)* | `src/01_collect_inputs.sh` | I installed `syft 1.58.0` and `grype 0.124.0` inside the project folder, then saved a package list (SBOM) and a vulnerability report for each container (`2,707` raw matches, `2,021` unique package-vulnerability pairs). | `[Verified by Testing]` |
| **Step 2: Risk Graph** *(Air-gapped)* | `src/02_graph_risk.py`, `src/sensitivity_sweep.py`, `tests/` | I linked containers, packages and vulnerabilities into one graph (`2,877` points, `4,654` links) and traced each flaw back to the machines it affects. I also rebuilt `515` missing `npm` links, added two other scoring methods to compare against (`VCS`, `SSVC`) and wrote tests (`34/34` pass). | `[Verified by Testing]` |
| **Typed Schema** | `src/schemas.py` | I fixed the exact format every answer must follow, so a badly shaped answer is rejected. | `[Verified by Testing]` |
| **Step 3: Offline SLM** *(Air-gapped CPU)* | `src/03_graphrag_slm.py` | I ran a small language model on the CPU only (no GPU). For each alert, I gave it just the nearby part of the graph (under `500` tokens). I fixed the settings (`temperature=0.0`, `seed=42`) so runs can be repeated. | `[Verified by Testing]` |
| **Step 4: Evaluation & Judge** *(Air-gapped)* | `src/04_eval_harness.py`, `src/compute_orr.py`, `src/05_llm_judge_gptoss.py` | I compared answers with and without the graph, checked them with fixed rules, caught bad downgrades and used a second model as an LLM-as-a-judge. I also timed it on my laptop and made the charts. | `[Verified by Testing]` |

---

## Threat Model & Scope Assumptions `[Personal Opinion]` / `[Cited Research]`

- **Target threat:** Known software supply-chain vulnerabilities inside pinned industrial edge containers running on an air-gapped Operational Technology (OT) network.
- **Trust boundary:** Static `syft` SBOM and `grype` vulnerability snapshots are treated as vetted offline inputs; all model-generated text is treated as untrusted until checked by deterministic rules.
- **Why offline SLMs:** Factory OT networks cannot send internal software inventories to external cloud services, so triage must run locally with zero internet calls after the initial snapshot.
- **Current non-goals:** Runtime call-graph reachability, compromised SBOM generators, and live zero-day detection sit outside this baseline prototype and belong on the production-readiness roadmap below.

---

## How My Work Compares With Published Research `[Cited Research]` / `[Verified by Testing]`

- **SBOM sparsity (`arXiv:2607.22140v4`, 78K SBOM study):** The paper shows real-world SBOMs often miss dependency edges. My `plc-gateway` container confirmed this with an initial `0.8501` orphan ratio before my `npm` path recovery cut it to `0.0095`.
- **Graph propagation (`VCS` & `SSVC`):** My `R_prop` score extends Vulnerability Cascade Score (`VCS`) by weighting transitive reachability with ISA-95 physical criticality ($C_{\text{phys}}$), cutting low-criticality Top-15 alerts from `4` (`VCS`) and `9` (`CVSS-only`) to `0`.
- **Two-stage evaluation (`RAGAS`, `FActScore`, `G-Eval`, `MT-Bench`):** I combined deterministic atomic-claim checks (inspired by `RAGAS` and `FActScore`) with a position-swapped LLM judge (inspired by `MT-Bench` and `G-Eval`) to measure both factual grounding and operational clarity.
- **Multi-hop agents (`KG-Agent`, `arXiv:2402.11163`):** I kept lookup fixed to 2-hop ego-graphs because they fit under `500` tokens on 5 containers; agentic traversal becomes worthwhile when scaling to multi-plant fleets.

---

## Current Baseline vs. Production-Ready Roadmap `[Personal Opinion]`

| Stage | Current Prototype Baseline | Key Upgrades for Production Readiness |
| :--- | :--- | :--- |
| **1. Inputs & Advisories** | 5 pinned edge containers scanned once with `syft 1.58.0` and `grype 0.124.0` | Expand to `15–20` embedded Linux / Yocto stacks and add offline KEV, Exploit Prediction Scoring System (EPSS), and upstream advisory cross-checks |
| **2. Cyber-Physical Graph** | Deterministic `NetworkX` `R_prop` scorer, `npm` path recovery, `VCS`/`SSVC` baselines, `34/34` unit tests | Calibrate $C_{\text{phys}}$ with plant engineers; compare static reachability against runtime call graphs and Personalised PageRank |
| **3. Offline SLM** | CPU `llama.cpp` (`Q4_K_M`) with 2-hop GraphRAG, split prompts, downgrade gate, laptop RTX 4050 check | Run `Q4_K_M` vs `Q8_0` quantisation ablations and test `7B–14B` local SLMs on industrial x86 and Jetson edge hardware |
| **4. Evaluation** | Top-15 (`n = 15`) ORR audit, No-Graph ablation, single-author judge calibration (`n = 20`) | Scale sample size for tight confidence intervals, run multi-annotator OT engineer usability studies, and benchmark against historical industrial incidents |

---

## Improvements for Production Readiness

1. **Fuse offline exploit feeds (KEV & EPSS) and advisory cross-checks** `[Cited Research]` / `[Verified by Testing]`
   - **Problem identified:** My scorer currently matches `CVSS-only` on KEV (`NDCG@10 = 0.1776`), and `grype` produces stale `NO_FIX_AVAILABLE` rows and suspect downgrades (`node@16.20.2` → `11.0.0`).
   - **Impact:** Actively exploited bugs can rank behind unexploited hubs, and wrong upstream versions can mislead plant engineers.
   - **Production fix:** Add offline Cybersecurity and Infrastructure Security Agency (CISA) KEV, EPSS, and vetted upstream advisory snapshots into `02_graph_risk.py` so exploit likelihood and valid patch branches are verified before SLM generation.

2. **Scale evaluation sample size (`n > 15`) with statistical confidence intervals** `[Verified by Testing]` / `[Personal Opinion]`
   - **Problem identified:** Current checklist metrics use `n = 15` alerts, leaving wide 95% Wilson intervals where small model gaps overlap.
   - **Impact:** Small score gaps (such as `Qwen3.5-9B` `73.3%` vs `Llama-3.2-3B` `66.7%`) cannot be claimed as statistically proven without a larger test set.
   - **Production fix:** Expand the evaluation set to `100+` alerts across `15–20` industrial containers and report paired bootstrap tests alongside Wilson confidence intervals.

3. **Close the remaining prose gap and raise asset cap to `k = 4`** `[Verified by Testing]` / `[Personal Opinion]`
   - **Problem identified:** Small CPU models still trigger `4–6` `unacknowledged_no_fix` flags on `n = 15`, and `MAX_CONTEXT_ASSETS=3` dropped a 4th affected machine (`shopfloor-hmi`) on `Llama-3.2-3B`.
   - **Impact:** Unclear "no fix" wording or a missing machine name can cause wasted effort during short factory maintenance windows.
   - **Production fix:** Raise `MAX_CONTEXT_ASSETS` from `3` to `4` (costs only `~5` extra tokens), add an automatic retry loop when prose checks fail, and use clear no-fix templates.

4. **Replace single-author judge calibration with multi-annotator OT review** `[Cited Research]` / `[Personal Opinion]`
   - **Problem identified:** Judge calibration relied on one author (`n = 20`) and included one self-judged `Qwen3.8-27B-FP8` pair.
   - **Impact:** Single-annotator bias and possible judge self-preference weaken confidence in automated pairwise rankings.
   - **Production fix:** Run multi-annotator human judge scoring with independent OT security engineers and use a judge model family that never evaluates its own outputs.

5. **Replace synthetic ISA-95 weights with real downtime-cost $C_{\text{phys}}$** `[Personal Opinion]`
   - **Problem identified:** Current $C_{\text{phys}}$ weights (`0.25–1.00`) are hand-picked from ISA-95 tiers rather than measured factory downtime costs.
   - **Impact:** Risk rankings may not reflect true safety or financial loss on a specific production line.
   - **Production fix:** Calibrate $C_{\text{phys}}$ weights with factory operations teams and validate ranking shifts against real maintenance logs.

---

## How to Reproduce My Results `[Verified by Testing]`

- **Pinned container tags:** `nodered/node-red:3.1.9`, `eclipse-mosquitto:2.0.18`, `ultralytics/ultralytics:8.1.0-cpu`, `influxdb:2.7.5-alpine`, `grafana/grafana:10.2.3`.
- **Scanner versions & snapshot:** `syft 1.58.0` (CycloneDX 1.5 JSON) and `grype 0.124.0` static snapshots saved in `data/` (zero internet calls after Step 1).
- **Fixed decoding parameters:** `temperature=0.0`, `seed=42`, `n_ctx=2048`, `MAX_CONTEXT_ASSETS=3`.
- **Exact model IDs:** `Llama-3.2-3B-Instruct-Q4_K_M.gguf`, `Gemma-4-E4B-it-Q4_K_M.gguf`, `Qwen/Qwen3.5-9B`, `Qwen3.5-9B-Q4_K_M.gguf`, `mistralai/Mistral-7B-Instruct-v0.3`, `Qwen/Qwen3.8-27B-FP8`, `openai/gpt-oss-120b`.
- **Verification command:** `pytest -v` (`34/34` unit tests passing across `tests/test_graph_risk.py`, `tests/test_orr.py`, and `tests/test_llm_judge.py`).

## Quickstart

```bash
# Step 1: Collect syft SBOMs & grype vulnerability reports (online once)
bash src/01_collect_inputs.sh --smoke-test
bash src/01_collect_inputs.sh

# Step 2: Build NetworkX graph & run 34 unit tests (air-gapped)
pytest -v
python src/02_graph_risk.py

# Step 3: Run CPU llama.cpp GraphRAG checklists (air-gapped)
MAX_CONTEXT_ASSETS=3 LLM_CONTEXT_LEN=2048 python src/03_graphrag_slm.py --limit 1
MAX_CONTEXT_ASSETS=3 LLM_CONTEXT_LEN=2048 python src/03_graphrag_slm.py --limit 15

# Step 4: Run No-Graph baseline, ORR audits, & charts (air-gapped)
python src/04_eval_harness.py --mode baseline --skip-llm
python src/04_eval_harness.py --mode improved --skip-llm
```

## Repository Layout

- `data/` — 5 CycloneDX 1.5 SBOMs (`sboms/`), 5 `grype` JSONs (`vulns/`), and `asset_profiles.json`.
- `src/` — core pipeline (`01_collect_inputs.sh` to `05_llm_judge_gptoss.py`, `schemas.py`, `compute_orr.py`, `sensitivity_sweep.py`, `benchmark_laptop.py`, `analyze_websearch_similarity.py`).
- `experiments/` — one-off server run scripts, the 8-model benchmark and the SBOM audit.
- `tests/` — `test_graph_risk.py`, `test_orr.py`, and `test_llm_judge.py` (`34` unit tests).
- `outputs/` — verified JSON summaries (`v2_final_comparison.json`, `qwen35_9b_gpu_v2_final_summary.json`, `metrics_summary.json`, `orr_summary.json`, `sensitivity_sweep.json`, `laptop_benchmark.json`, `qwen38_*_summary.json`, `judge_qwen27b_*_summary.json`, `websearch_semantic_analysis.json`), sample checklists, and charts.
- `docs/` — `OBSERVATIONS.md`, `METRICS_AND_DECISIONS.md` and `LLM_AS_A_JUDGE.md`.
- `LIMITATIONS.md`, `PROGRESS.md` — known limits and my progress log.
