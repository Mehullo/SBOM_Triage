# EdgeSBOM-Triage

**Deterministic Cyber-Physical Graph Analytics and Offline CPU `llama.cpp` GraphRAG for Industrial Edge SBOMs**

I built this vertical-slice feasibility prototype across **5 pinned industrial edge containers** (`Node-RED`, `Mosquitto`, `Ultralytics`, `InfluxDB`, `Grafana`). It takes off-the-shelf `syft` and `grype` snapshots, runs a unit-tested `NetworkX` risk graph, generates offline repair checklists with a local Central Processing Unit (CPU) Small Language Model (SLM) (`Llama-3.2-3B-Instruct-Q4_K_M`, after testing `Gemma-4-E4B-it-Q4_K_M` too — replacing my earlier `Qwen2.5-3B` plan), and audits every output with rule-based checks.

---

## Equipment Used

- **CPU server:** Dual-socket Intel Xeon Platinum 8570 (`224` threads, `2.0 TiB` Random Access Memory [RAM]).
- **Shared GPU slice (untouched):** NVIDIA B200 Multi-Instance GPU (MIG) slice (`78.22 / 89.0 GB` / `80100 / 91136 MiB` used by **14** active jobs; **0 VRAM** used by my project).
- **Local toolchain:** Python virtual environment (`.venv/`) with CPU `llama.cpp`, `syft 1.58.0`, `grype 0.124.0`, and `NetworkX`.

## AI-Use Note

*I used the help of AI to document my chain of thoughts in a clean manner and to write syntax for less commonly used code. All architectural decisions were mine.*

---

## Architecture Overview

| Stage | File(s) | What I Built | Evidence Type |
| :--- | :--- | :--- | :---: |
| **Domain Model** | `data/asset_profiles.json` | 5 pinned edge containers with ISA-95 physical criticality tiers ($C_{\text{phys}} \in [0.25, 1.00]$) and parameters ($\gamma = 0.85$, $\alpha = 0.15$) | `[Personal Opinion]` / `[Cited Research]` |
| **Step 1: Input Layer** *(Online once)* | `src/01_collect_inputs.sh` | Installs `syft` + `grype` into `./bin`; exports 5 CycloneDX 1.5 Software Bill of Materials (SBOM) JSONs (`data/sboms/`) + 5 vulnerability reports (`data/vulns/`) | `[Verified by Testing]` |
| **Step 2: Risk Engine** *(Air-gapped)* | `src/02_graph_risk.py`, `tests/test_graph_risk.py` | `NetworkX` directed graph, cycle-safe reverse breadth-first search (`G.reverse()`), Common Vulnerability Scoring System (CVSS) baseline check, and `13/13` unit tests | `[Verified by Testing]` |
| **Typed Contracts** | `src/schemas.py` | Pydantic v2 `RemediationChecklist`, `SubgraphContext`, and `GroundingAuditResult` schemas for strict JavaScript Object Notation (JSON) output | `[Verified by Testing]` |
| **Step 3: Edge SLM** *(Air-gapped CPU)* | `src/03_graphrag_slm.py` | 2-hop Graph-Retrieval-Augmented Generation (GraphRAG) subgraphs (`<500` tokens) run on CPU `llama.cpp` (`n_gpu_layers=0`, `n_threads=8`, `n_ctx=2048`, `temperature=0.0`, `seed=42`) | `[Verified by Testing]` |
| **Step 4: Eval Harness** *(Air-gapped)* | `src/04_eval_harness.py` | No-Graph baseline, deterministic field + prose audit, downgrade version check, `outputs/metrics_summary.json`, and Matplotlib charts | `[Verified by Testing]` |
| **Remote Ops** | `scripts/sync_to_dgx.py`, `scripts/pull_from_dgx.py`, `scripts/dgx_exec.py` | Syncs files, runs commands in ephemeral Jupyter terminals, and keeps all writes inside `rehan1/Mehul/EdgeSBOM-Triage/` | `[Verified by Testing]` |

---

## Verified Step 4 Results (`outputs/metrics_summary.json`)

`[Verified by Testing]` Evaluated on the Top-15 prioritised Common Vulnerabilities and Exposures (CVE) alerts using CPU-only `Llama-3.2-3B-Instruct-Q4_K_M.gguf` (`model_key: "llama32_3b"`, SHA-256 `6c1a2b41...`, `0` VRAM used).

| Metric | GraphRAG (`raw_baseline`) | GraphRAG (`improved`) | No-Graph (`raw_baseline`) | No-Graph (`improved`) |
| :--- | :---: | :---: | :---: | :---: |
| **Schema Validity (%)** | 100.0% (15/15) | 100.0% (15/15) | 100.0% (15/15) | 100.0% (15/15) |
| **Field Hallucination Rate (%)** | 0.0% (0/15) | 0.0% (0/15) | 100.0% (15/15) | 100.0% (15/15) |
| **CVE / Package Match** | 15/15 / 15/15 | 15/15 / 15/15 | 15/15 / 15/15 | 15/15 / 15/15 |
| **Fixed Version / Assets Grounded** | 15/15 / 15/15 | 15/15 / 15/15 | 1/15 / 0/15 | 1/15 / 0/15 |
| **Online-Command Violations** | 0 | 0 | 0 | 0 |
| **Prose Audit Flagged Rows** | — | **9/15** (`4` no-fix, `2` pinned vuln, `2` latest, `1` stray `1.2.1`) | — | **1/15** (`1` stray version) |
| **Suspect Downgrade Advisories** | — | **1** (Rank #13 `CVE-2026-111497`: `node@16.20.2` → `11.0.0`) | — | — |
| **Mean Time to First Token (TTFT)** | 2.029 s | 2.029 s | 10.977 s | 10.977 s |
| **Mean / `p50` / `p95` Latency (s)** | 15.004 / 14.520 / 16.409 | 15.004 / 14.520 / 16.409 | 24.543 / 24.238 / 26.600 | 24.543 / 24.238 / 26.600 |
| **Gen / Overall Speed (tok/s)** | 19.17 / 16.62 | 19.17 / 16.62 | 14.04 / 7.73 | 14.04 / 7.73 |
| **Peak RAM (GB)** | 3.687 GB | 3.687 GB | 3.574 GB | 3.574 GB |
| **False Positives Eliminated** | — | 0 | — | 0 |

- **Alert Noise Reduction:** `[Verified by Testing]` **64.79%** reduction (`CVSS ≥ 7.0`, $C_{\text{phys}} \le 0.50$). Top-15 mean $C_{\text{phys}}$: **`1.000`** (`R_prop`) and **`0.917`** (`VCS`) vs **`0.633`** (`CVSS-only`); low-criticality alerts in Top-15: **`0`** vs **`2`** vs **`9`**.
- **SBOM Orphan Ratios ($\rho$):** `[Verified by Testing]` `plc-gateway` **`0.8501`** (`448/527`, `sparse_unknown`, `d_eff=1` fallback), `mqtt-broker` **`0.0476`**, `vision-defect-ai` **`0.0262`**, `shopfloor-hmi` **`0.0101`**, `ts-historian` **`0.0072`**.
- **DGX Shared-GPU Load Gate:** `[Verified by Testing]` Skipped `vLLM` ceiling run (`skipped_shared_gpu_busy` via plain `nvidia-smi` fallback: **14** active compute processes, **`78.22 / 89.0 GB`** / **`80100 / 91136 MiB`** VRAM used > **50 GB** gate; `enable_thinking=False` logged in `improved` mode).
- **Audit Log & Charts:** [hallucination_audit_log.md](outputs/sample_checklists/hallucination_audit_log.md), [alert_triage_shift.png](outputs/charts/alert_triage_shift.png), and [hallucination_comparison.png](outputs/charts/hallucination_comparison.png).

---

## Key Step 4 Fixes Applied

1. **Priority: 10/10 — Prose-vs-Field Contradictions** `[Verified by Testing]`
   - **Problem identified:** Field-only checks gave GraphRAG `15/15` even when free-text upgrade steps contradicted `fixed_version` or gave unsafe air-gapped advice.
   - **Impact:** An operator could see a valid JSON patch version followed by *"No upstream fix is currently available"* or *"latest version"*.
   - **Potential fix:** Add a deterministic prose audit scanning `offline_upgrade_steps` for contradictions, pinned vulnerable versions, *"latest version"*, and stray version strings.
   - **Methodology & results:** Implemented inside `src/04_eval_harness.py` (`improved` mode) with zero extra model calls. Flagged **9/15** GraphRAG rows (`4` contradictory no-fix, `2` pinned vulnerable, `2` latest version, `1` stray `1.2.1`) and **1/15** No-Graph stray version.

2. **Priority: 9/10 — Upstream Advisory Downgrade Check** `[Verified by Testing]`
   - **Problem identified:** `grype` attached `fixed_version: "11.0.0"` to `node@16.20.2` (`CVE-2026-111497`), which is a downgrade.
   - **Impact:** Strict grounding makes small models copy the bad version faithfully into operator checklists.
   - **Potential fix:** Compare installed and fixed versions before scoring and flag any backwards fix as suspect.
   - **Methodology & results:** Added a deterministic version-order check in `src/04_eval_harness.py`. It caught Rank #13 (`CVE-2026-111497`, `node@16.20.2` → `11.0.0`) and marked it `SUSPECT_ADVISORY_DOWNGRADE`.

3. **Priority: 8/10 — Metadata Provenance & MIG Parser Fixes** `[Verified by Testing]`
   - **Problem identified:** Saved JSONL rows carried a stale `gemma4` label, and the first GPU parser logged a hard-coded fallback total instead of the real MIG limit.
   - **Impact:** Drifted labels weaken audit trust even when scored numbers are correct.
   - **Potential fix:** Stamp the exact model key, name, and SHA-256 hash onto each JSONL row and parse real MIG memory values from `nvidia-smi`.
   - **Methodology & results:** Updated both JSONLs with `model_key: "llama32_3b"` and SHA-256 `6c1a2b41...` (0 inference). Fixed the MIG parser to report **`78.22 / 89.0 GB`** (`80100 / 91136 MiB`).

---

## Recommended Research Additions (10-Week Warwick Plan)

1. **Priority: 10/10 — Offline Exploit Feeds (KEV & EPSS)** `[Cited Research]` / `[Personal Opinion]`
   - **Problem identified:** My graph uses only CVSS and links, missing active attack signals (`NDCG@10 = 0.1089` vs `0.1776` for CVSS-only on 8 CISA Known Exploited Vulnerabilities [KEV] packages).
   - **Impact:** High-degree shared hubs (`musl`, `zlib`) can push actively exploited bugs lower in the queue.
   - **Potential fix:** Add offline CISA KEV and Exploit Prediction Scoring System (EPSS) snapshots into the starting node score and re-measure `NDCG@10`.

2. **Priority: 9/10 — Deeper SBOM Dependency Recovery** `[Verified by Testing]` / `[Cited Research]`
   - **Problem identified:** `plc-gateway` has an orphan ratio of `0.8501` (`448/527`), so fallback edges pull all Top-15 alerts onto one machine.
   - **Impact:** High sparsity hides true package depth and triggers warning fatigue.
   - **Potential fix:** Parse lockfiles and build manifests (`npm ls`, container layers) to replace fallback edges with real dependency links.

3. **Priority: 8/10 — Low-End Factory PC Benchmarking** `[Personal Opinion]` / `[Verified by Testing]`
   - **Problem identified:** My fast CPU timings came from a server-grade Xeon Platinum 8570, not a small-factory desktop.
   - **Impact:** Real shop-floor latency (`mean`, `p95`, and TTFT) will be higher on 4-core or 8-core hardware.
   - **Potential fix:** Re-benchmark the top 2 quantised SLMs on a consumer laptop or edge mini-PC using Key-Value (KV) prefix caching and a shorter system prompt.

4. **Priority: 7/10 — Engineer-Calibrated Weights & Usability Study** `[Personal Opinion]`
   - **Problem identified:** My physical criticality weights (`1.00, 0.75, 0.50, 0.50, 0.25`) are hand-picked ISA-95 tiers rather than measured downtime costs.
   - **Impact:** Real machines with the same tier can carry very different safety or downtime losses.
   - **Potential fix:** Calibrate continuous $C_{\text{phys}}$ weights and test checklist clarity with Operational Technology (OT) engineers at Warwick.

---

## Repository Layout

```text
EdgeSBOM-Triage/
├── data/
│   ├── sboms/                  # 5 CycloneDX 1.5 JSON SBOMs (via syft)
│   ├── vulns/                  # 5 grype JSON vulnerability reports
│   └── asset_profiles.json     # ISA-95 physical criticality weights (C_phys)
├── src/
│   ├── 01_collect_inputs.sh    # Installs syft & grype in ./bin; exports JSON snapshots
│   ├── 02_graph_risk.py        # NetworkX cyber-physical graph + risk scorer
│   ├── 03_graphrag_slm.py      # 2-hop ego-graph + CPU llama.cpp + Pydantic v2
│   ├── 04_eval_harness.py      # Eval harness, prose audit, downgrade check, charts
│   └── schemas.py              # Pydantic v2 RemediationChecklist schema
├── tests/
│   └── test_graph_risk.py      # 13 pytest unit tests for risk scoring & invariants
├── outputs/
│   ├── metrics_summary.json    # Verified baseline & improved metrics
│   ├── sample_checklists/      # Checklists & hallucination_audit_log.md
│   └── charts/                 # alert_triage_shift.png & hallucination_comparison.png
├── scripts/                    # DGX sync, pull, and sandbox execution helpers
├── LIMITATIONS.md              # Priority-ordered limits & research gaps
├── OBSERVATIONS.md             # Key verified findings & observations
├── METRICS_AND_DECISIONS.md    # Locked metrics & design decisions
├── PROGRESS.md                 # 48-hour sprint tracker
└── README.md
```

---

## Quickstart

```bash
# Step 1: Collect syft SBOMs & grype vuln reports (smoke-test Mosquitto first)
bash src/01_collect_inputs.sh --smoke-test
bash src/01_collect_inputs.sh

# Step 2: Build NetworkX graph & run unit tests (air-gapped)
pytest -v
python src/02_graph_risk.py

# Step 3: Run CPU llama.cpp GraphRAG checklists (smoke-test 1 CVE first)
python src/03_graphrag_slm.py --limit 1
python src/03_graphrag_slm.py --limit 15

# Step 4: Run No-Graph baseline, deterministic audits, & charts
python src/04_eval_harness.py --mode baseline --skip-llm
python src/04_eval_harness.py --mode improved --skip-llm
```
