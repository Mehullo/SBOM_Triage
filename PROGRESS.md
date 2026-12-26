# EdgeSBOM-Triage — 48-Hour Sprint Progress Tracker

**Target:** Verifiable **v1.0 Strengths-First Vertical Slice** (5 industrial edge containers via `syft` + `grype`, unit-tested `NetworkX` cyber-physical risk graph, offline CPU `llama.cpp` using `Llama-3.2-3B-Instruct-Q4_K_M` and `Gemma-4-E4B-it-Q4_K_M` — replacing my initial `Qwen2.5-3B` target — with 2-hop Graph-Retrieval-Augmented Generation [GraphRAG], Pydantic v2 schemas, and deterministic audits).

---

## Current Status

* **Current Phase:** Day 2, Hours 12–14 Complete (Step 4 Evaluation Harness, Prose Audit, Downgrade Check, Metadata Fix, & MIG Parser Verified) — Ready for Final Polish (H 15–16)
* **Blockers:** None

---

## Milestone Checklist

| Block | Milestone | Status | Key Artefact(s) | Verified Metrics / Notes `[Verified by Testing]` |
| :--- | :--- | :--- | :--- | :--- |
| **Setup (Hr 0)** | Repo scaffold, `jupyter-dgx` skill, DGX helpers (`sync`, `pull`, `exec`) | **Done** | `.agents/skills/jupyter-dgx/SKILL.md`, `scripts/*.py` | Sandbox verified at `rehan1/Mehul/EdgeSBOM-Triage/` |
| **Day 1 (H 1–2)** | Sandbox `syft` + `grype`, 5 CycloneDX 1.5 Software Bill of Materials (SBOM) + 5 vulnerability JSONs | **Done** | `src/01_collect_inputs.sh`, `data/sboms/`, `data/vulns/` (on DGX) | `syft 1.58.0`, `grype 0.124.0`; **1,739 purl packages**, **469/469 non-empty dep refs**, **2,707 raw Common Vulnerabilities and Exposures (CVE)** (`1,161` Crit/High, `1,912` with fix, `2,456` with CVSS) |
| **Day 1 (H 3–6)** | `NetworkX` cyber-physical risk engine + ISA-95 $C_{\text{phys}}$ + DG-VCP VCS + Orphan Ratio (`d_eff=1`) + SSVC + unit tests | **Done** | `src/02_graph_risk.py`, `tests/test_graph_risk.py`, `outputs/prioritized_risks.json` | **13/13 pytest**; **64.79% Alert Fatigue Reduction** ($C_{\text{phys}}\le 0.50$); Top-15 Mean $C_{\text{phys}}$: **1.000 (`R_prop`) / 0.917 (`VCS`) vs 0.633 (CVSS)**; Low-$C_{\text{phys}}$: **0 vs 2 vs 9**; SSVC: `Act:37, Attend:131, Track:106` |
| **Day 1 (H 7–8)** | CPU `llama-cpp-python 0.3.38` + text-only `Gemma-4-E4B` & `Qwen3.5-4B` + 1-CVE smoke test | **Done** | `src/schemas.py`, `src/03_graphrag_slm.py`, `outputs/smoke_*.jsonl` | `n_gpu_layers=0, n_threads=8, n_ctx=2048`; all 15 subgraphs `<500t`; Smoke #1: `Gemma-4` `62.5s / 7.16GB`, `Qwen3.5` `53.7s / 4.14GB`, **0 VRAM** |
| **Day 2 (H 9–11)** | Top-15 GraphRAG offline checklists + model screening (`Llama-3.2-3B-Instruct-Q4_K_M` selected) | **Done** | `outputs/checklists_graphrag*.jsonl`, `outputs/step3_summary.json`, `outputs/sample_checklists/` | **30/30 valid (100%)**, **30/30 exact field grounding**, **0 online-cmd violations**, `867.7s` wall time. `Gemma-4`: `mean 55.8s, p50 49.9s, p95 72.8s, 7.11 tok/s, 7.37GB, 0 artefacts`. `Qwen3.5`: `mean 57.7s, p50 53.1s, p95 71.6s, 7.95 tok/s, 4.33GB, 16 grammar artefacts` |
| **Day 2 (H 12–14)** | No-Graph baseline, deterministic field + prose audit, downgrade check, metadata SHA-256 tagger, MIG parser fix, charts | **Done** | `src/04_eval_harness.py`, `outputs/checklists_nograph.jsonl`, `outputs/metrics_summary.json`, `outputs/charts/*.png`, `outputs/sample_checklists/hallucination_audit_log.md` | **GraphRAG 0.0% (0/15) vs No-Graph 100.0% (15/15)** field hallucinations in both modes; **15/15 (100.0%)** schema valid; **0** false positives eliminated; **Prose audit:** `9/15` GraphRAG flagged (`4` contradictory no-fix, `2` pinned vulnerable, `2` latest version, `1` stray `1.2.1`) & `1/15` No-Graph stray version; **Downgrade check:** Rank #13 (`CVE-2026-111497`, `node@16.20.2` → `11.0.0`) flagged `SUSPECT_ADVISORY_DOWNGRADE`; **Provenance:** `model_key: "llama32_3b"`, SHA-256 `6c1a2b41...` stamped on both JSONLs (`0` inference); **Latency/RAM:** GraphRAG `15.004 / 14.520 / 16.409 s, TTFT 2.029 s, 19.17 gen / 16.62 overall tok/s, 3.687 GB`; No-Graph `24.543 / 24.238 / 26.600 s, TTFT 10.977 s, 14.04 gen / 7.73 overall tok/s, 3.574 GB`; **DGX vLLM:** `skipped_shared_gpu_busy` (`14` procs, **`78.22 / 89.0 GB`** / `80100 / 91136 MiB` VRAM > `50 GB`, `enable_thinking=False`) |
| **Day 2 (H 15–16)** | Polish `README.md`, `LIMITATIONS.md`, `OBSERVATIONS.md`, `METRICS_AND_DECISIONS.md`, and 3-page report PDF | **In Progress** | `README.md`, `LIMITATIONS.md`, `OBSERVATIONS.md`, `METRICS_AND_DECISIONS.md`, Report PDF | Docs polished with first-person style, priority scores, and evidence tags |

---

## Priority-Ordered Open Actions

1. **Priority: 10/10 — Finalise 3-page technical report PDF** `[Personal Opinion]`
   - **Problem identified:** I need a short, readable PDF matching my verified v1.0 numbers for the Warwick application.
   - **Impact:** Reviewers can scan the method, results, and honest limits in under 5 minutes.
   - **Potential fix:** Copy the locked Step 4 table, charts, and top research gaps into a clean 3-page PDF and double-check every figure against `outputs/metrics_summary.json`.

2. **Priority: 9/10 — Plan offline KEV/EPSS feeds for Warwick Week 1** `[Cited Research]` / `[Personal Opinion]`
   - **Problem identified:** My current scorer lacks real-world exploit feeds (`NDCG@10 = 0.1089` vs `0.1776` for CVSS-only).
   - **Impact:** Actively exploited bugs can sit behind unexploited hub packages.
   - **Potential fix:** Add offline CISA Known Exploited Vulnerabilities (KEV) and Exploit Prediction Scoring System (EPSS) feeds into the risk formula first thing during the internship.
