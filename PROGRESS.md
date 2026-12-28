# EdgeSBOM-Triage — 48-Hour Sprint Progress Tracker

**Target:** Ship a clean, verifiable **offline industrial Software Bill of Materials (SBOM) triage prototype** addressing a growing shop-floor security concern (5 pinned industrial edge containers via `syft` and `grype`, unit-tested `NetworkX` cyber-physical risk graph, offline Central Processing Unit [CPU] `llama.cpp` Small Language Model [SLM] with 2-hop Graph-Retrieval-Augmented Generation [GraphRAG], Graphics Processing Unit [GPU] and cloud Large Language Model [LLM] comparisons, and deterministic audits).

## Equipment Used

- **Server CPU:** Dual-socket Intel Xeon server processor (used for all air-gapped SLM runs with `0` GPU memory).
- **Server GPU:** Shared NVIDIA B200 GPU slice (used only for the larger `27B` and `120B` comparison runs, taking `~33.8 GB` GPU memory for `Qwen3.8-27B-FP8`, stopped cleanly afterwards).
- **Consumer Laptop:** Ryzen 7 laptop (`15.29 GB` Random Access Memory [RAM], RTX 4050 with `6,141 MiB` GPU memory) used to test local shop-floor speed.

## AI-Use Disclosure & Evidence Labels

- **AI-Use Disclosure:** I used the help of AI to document my chain of thoughts in a clean manner and to write syntax of not commonly used code. The architectural decisions were up to me.
- **Evidence Labels:**
  - `[Verified by Testing]` — measured directly from my saved outputs in `outputs/*.json`.
  - `[Cited Research]` — drawn from published papers or external standards.
  - `[Personal Opinion]` — my own engineering judgement or open action item.

---

## Current Status

- **Current Phase:** Day 2, Hours 15–16 — All v1.0 Experiments, `v2_final` Pipeline Regenerations, `34/34` Unit Tests, LLM-as-a-Judge Suites, and Documentation Polish Complete `[Verified by Testing]`
- **Blockers:** None

---

## Milestone Checklist

*One-line baseline note:* Every local GraphRAG run below passed the JavaScript Object Notation (JSON) schema check (`15/15`), so I list only the metrics that separate models.

| Block | Milestone | Status | Key Artefact(s) | Verified Key Results `[Verified by Testing]` |
| :--- | :--- | :--- | :--- | :--- |
| **Setup (Hr 0)** | Repo scaffold, `jupyter-dgx` skill, remote sync helpers (`sync`, `pull`, `exec`) | **Done** | `.agents/skills/jupyter-dgx/SKILL.md`, `scripts/*.py` | Sandbox verified inside `rehan1/Mehul/EdgeSBOM-Triage/` |
| **Day 1 (H 1–2)** | Sandbox `syft` + `grype`, 5 CycloneDX 1.5 Software Bill of Materials (SBOM) + 5 vulnerability JSONs | **Done** | `src/01_collect_inputs.sh`, `data/sboms/`, `data/vulns/` | `syft 1.58.0`, `grype 0.124.0`; `1,502` package nodes, `2,707` raw Common Vulnerabilities and Exposures (CVE) matches (`2,021` unique `(package, cve_id)` pairs attached) |
| **Day 1 (H 3–6)** | `NetworkX` cyber-physical risk engine + ISA-95 $C_{\text{phys}}$ + `npm` path edges + Vulnerability Cascade Score (`VCS`) + Stakeholder-Specific Vulnerability Categorisation (`SSVC`) + unit tests | **Done** | `src/02_graph_risk.py`, `src/sensitivity_sweep.py`, `outputs/prioritized_risks.json`, `outputs/sensitivity_sweep.json` | **`34/34` pytest**; `plc-gateway` orphan ratio cut **`0.8501 → 0.0095`** (`515` `inferred_npm_path` edges; all 5 assets `ok_for_reachability`); **`64.79%`** alert noise reduction; Top-15 mean $C_{\text{phys}}$: **`1.000`** (`R_prop`) / `0.817` (`VCS`) vs `0.633` (Common Vulnerability Scoring System [CVSS]-only); low-$C_{\text{phys}}$ alerts: **`0`** vs `4` vs `9`; SSVC: `Act: 37, Attend: 131, Track: 106` |
| **Day 1 (H 7–8)** | CPU `llama-cpp-python` + 1-CVE smoke tests (`Gemma-4-E4B`, `Qwen3.5-4B`) | **Done** | `src/schemas.py`, `src/03_graphrag_slm.py`, `outputs/smoke_*.jsonl` | `n_gpu_layers=0, n_threads=8, n_ctx=2048`; all 15 subgraphs `<500` tokens; **`0` GPU memory** |
| **Day 2 (H 9–11)** | Top-15 GraphRAG model screening (`Llama-3.2-3B-Instruct-Q4_K_M`, `Gemma-4-E4B`, `Mistral-7B`, `Qwen3.5-9B`) | **Done** | `outputs/checklists_graphrag_*.jsonl`, `outputs/mistral7b_summary.json`, `outputs/qwen35_9b_summary.json` | `Llama-3.2-3B` CPU: `15.004 s`, `3.687 GB` RAM, `0` GPU memory. `Mistral-7B` GPU: `7.082 s`, `14/15` exact / `14/15` clean. `Qwen3.5-9B` CPU: `72.44 s`, `8.414 GB` RAM, `0` GPU memory, **`15/15` clean prose** |
| **Day 2 (H 12–13)** | No-Graph baseline, hardened Operator-Ready Rate (ORR) & prose audit, downgrade check, consumer laptop benchmark, charts | **Done** | `src/04_eval_harness.py`, `src/compute_orr.py`, `outputs/v2_final_comparison.json`, `outputs/laptop_benchmark.json`, `outputs/charts/*.png` | `v2_final` System ORR: `Llama-3.2-3B` **`10/15` (`66.67%`)**, `Qwen3.8-27B-FP8` `9/15` (`60.0%`), `Gemma-4-E4B` `8/15` (`53.33%`), `gpt-oss-120b` `6/15` (`40.0%`, `7` online-command violations); Laptop RTX 4050 (`n = 3`): **`4.871 s`** (`5.5×` faster than laptop CPU `26.908 s`) |
| **Day 2 (H 13–14)** | Server GPU **`Qwen3.8-27B-FP8`** + **`openai/gpt-oss-120b`** ceiling runs | **Done** | `outputs/qwen38_27b_summary.json`, `outputs/gptoss120b_summary_v2.json` | `Qwen3.8-27B-FP8`: `15/15` clean prose, `11.107 s`, `~33.8 GB` GPU memory (`No-Graph`: `0/15`). `gpt-oss-120b` (`max_tokens=2048`, `8` workers): `15/15` exact, `14/15` clean prose, `72.04 s` wall time. Without the downgrade gate, all 5 scales (`3B → 120B`) blindly pinned `node@16.20.2` → `11.0.0` |
| **Day 2 (H 14)** | **`k = 3 → 5`** context-window sweep (`MAX_CONTEXT_ASSETS`, `LLM_CONTEXT_LEN`) | **Done** | `outputs/qwen38_ctx_sweep_summary.json` | Invariant **`15/15`** exact grounding and clean prose across `k=3` (`918.2` tokens, `11.441 s`), `k=4` (`923.1`, `11.169 s`), `k=5` (`923.1`, `11.183 s`) |
| **Day 2 (H 14–15)** | Parallel position-swapped LLM-as-a-Judge (`Qwen3.8-27B-FP8`) + human calibration | **Done** | `src/05_llm_judge_gptoss.py`, `LLM_AS_A_JUDGE.md`, `outputs/judge_qwen27b_*_summary.json` | `Qwen/Qwen3.8-27B-FP8` default judge: **`18/20` (`90.0%`)** human agreement. `v2_final` wins: `Gemma-4-E4B` **`11–2`** vs `Llama-3.2-3B`, `Gemma-4-E4B` **`8–4`** vs `gpt-oss-120b`, `Llama-3.2-3B` **`6–5`** vs `gpt-oss-120b`. v1 wins: `Qwen-27B` **`14–0`** vs `Llama-3B`, `Qwen-9B` **`13–1`** vs `Llama-3B`, `gpt-oss-120b` **`12–1`** vs `Qwen-9B` |
| **Day 2 (H 15–16)** | Polish `README.md`, `LIMITATIONS.md`, `OBSERVATIONS.md`, `METRICS_AND_DECISIONS.md`, `LLM_AS_A_JUDGE.md`, and `PROGRESS.md` | **Done** | Root markdown docs | First-person singular, British English, priority scores, evidence labels, refreshed `outputs/*.json` numbers |

---

## Priority-Ordered Open Actions

1. **Priority: 10/10 — Finalise technical report PDF** `[Personal Opinion]`
   - **Problem identified:** I still need a crisp PDF report matching my verified `v2_final` numbers, frontier web-search comparison, and charts.
   - **Impact:** An engineering or security reviewer can scan my threat model, ablations, model trade-offs, and production-readiness gaps in under 5 minutes.
   - **Potential fix:** Assemble the verified risk table, `v2_final` ORR table (including `Qwen3.5-9B` GPU at `11/15`), `Claude Sonnet 5.6 Med` web-search findings, and Matplotlib charts into a clean PDF.

2. **Priority: 9/10 — Fuse offline exploit feeds (KEV & EPSS) and advisory cross-checks for production** `[Cited Research]` / `[Verified by Testing]`
   - **Problem identified:** Baseline `R_prop` only matches `CVSS-only` on Known Exploited Vulnerabilities (KEV) (Normalised Discounted Cumulative Gain `NDCG@10 = 0.1776`), and `grype` misses distribution backport fixes (such as `node@16.20.2` → `11.0.0`).
   - **Impact:** Actively exploited bugs can rank behind unexploited hubs, and stale scanner fixes can mislead plant engineers.
   - **Potential fix:** Add offline Cybersecurity and Infrastructure Security Agency (CISA) KEV, Exploit Prediction Scoring System (EPSS), and upstream advisory cross-checks into `02_graph_risk.py` before production deployment.

3. **Priority: 8/10 — Expand sample size (`n > 15`) and multi-annotator OT review** `[Personal Opinion]`
   - **Problem identified:** Current checklist scores use `n = 15` alerts and single-author judge calibration (`n = 20`), which creates wide confidence intervals.
   - **Impact:** Small gaps between models cannot yet be claimed as statistically significant.
   - **Potential fix:** Scale evaluation to `100+` alerts across `15–20` industrial containers and run multi-annotator human judge reviews with independent Operational Technology (OT) engineers.
