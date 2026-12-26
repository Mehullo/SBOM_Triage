# EdgeSBOM-Triage

**Offline, Zero-Trust Software Bill of Materials (SBOM) Risk Triage for Industrial Edge Devices**

An end-to-end air-gapped prototype combining Anchore `syft` (CycloneDX 1.5), a local SQLite vulnerability index (`OSV.dev` + `CISA KEV` + `EPSS`), deterministic `NetworkX` cyber-physical risk propagation, and quantised open-weights SLMs (`llama.cpp` `Q4_K_M` GGUF) with GraphRAG and Pydantic v2 JSON schema enforcement.

---

## Architecture Overview

| Phase / Layer | File / Path | Responsibility | Key Design Decisions & Rationale |
| :--- | :--- | :--- | :--- |
| **Domain Model** | `data/asset_profiles.json` | Defines 8 shop-floor edge containers, physical criticality $C_{\text{phys}} \in [0.40, 1.00]$, and scoring hyperparameters | Encodes Industrial & Systems Engineering (ISE) operational disruption impact (PLC Gateway `1.00` vs. HMI `0.40`) separately from code |
| **Phase 1: Ingestion** *(Online once)* | `src/01_collect_sboms.sh` | Extracts CycloneDX 1.5 JSON SBOMs into `data/sboms/` | Uses `syft registry:<image>` directly so DGX extraction works without root or a local Docker daemon |
| **Phase 1: Ingestion** *(Online once)* | `src/02_build_vuln_db.py` | Downloads OSV.dev, CISA KEV, and EPSS dumps into indexed SQLite (`data/vuln_db/offline_vulns.db`) and matches SBOMs offline | Single portable SQLite file satisfies air-gap zero-trust requirements while reproducing real-world alert fatigue (300–1,500+ raw alerts) |
| **Phase 2: Air-Gapped Triage** *(Zero network)* | `src/03_graph_risk.py` | Builds NetworkX heterogeneous graph $G=(V,E)$, computes $S(v)$ and $R_{\text{prop}}(p)$, compares vs. CVSS-only baseline, exports `triage_explorer.html` | Deterministic, explainable graph propagation (hop-decay $\gamma=0.85$, blast-radius $\alpha=0.15$) requires zero labeled breach training data |
| **Contracts & Schemas** | `src/schemas.py` | Pydantic v2 models (`RemediationChecklist`, `SubgraphContext`, `HallucinationAuditResult`) | Feeds `model_json_schema()` directly into `llama-cpp-python` JSON grammar to guarantee 100% parseable outputs |
| **Phase 2: Air-Gapped Triage** *(Zero network)* | `src/04_graphrag_slm.py` | Serializes 2-hop ego-graphs (<1,200 tokens) and runs quantised GGUF SLMs (`Qwen2.5-7B`, `Llama-3.2-3B`) via `llama.cpp` | `temperature=0.0, seed=42` + JSONL checkpointing; benchmarks both DGX GPU (`n_gpu_layers=-1`) and SME CPU-only (`n_gpu_layers=0`) |
| **Phase 3: Evaluation** *(Zero network)* | `src/05_benchmark_eval.py` | Injects 6 historical supply-chain CVEs, measures Precision/Recall/NDCG@10, latency, and rule-based hallucination rate (GraphRAG vs. No-Graph) | Deterministic verifier eliminates LLM-as-a-judge bias by checking exact Entity, Version, and Asset grounding against $G$ |
| **DGX Ops** | `scripts/sync_to_dgx.py`, `scripts/pull_from_dgx.py` | Transfers code and outputs over Jupyter Contents REST API | Avoids SSH dependencies and keeps heavy `.db`/`.gguf` files out of GitHub while enforcing the `Mehul/EdgeSBOM-Triage/` sandbox |

---

## Repository Layout

```text
EdgeSBOM-Triage/
├── .agents/skills/jupyter-dgx/SKILL.md  # DGX sandbox & GPU guardrail workflow
├── data/
│   ├── asset_profiles.json              # Shop-floor C_phys weights & hyperparameters
│   ├── sboms/                           # CycloneDX 1.5 JSON SBOMs (8 in v1.0)
│   └── vuln_db/                         # Local SQLite DB & raw dumps (gitignored)
├── src/
│   ├── schemas.py                       # Pydantic v2 contracts
│   ├── 01_collect_sboms.sh              # Syft SBOM extraction
│   ├── 02_build_vuln_db.py              # OSV + KEV + EPSS SQLite builder & matcher
│   ├── 03_graph_risk.py                 # NetworkX cyber-physical risk propagation
│   ├── 04_graphrag_slm.py               # llama.cpp GGUF GraphRAG checklist generator
│   └── 05_benchmark_eval.py             # Historical CVE & hallucination benchmark
├── scripts/
│   ├── sync_to_dgx.py                   # Upload code/configs to DGX via REST API
│   └── pull_from_dgx.py                 # Pull outputs/logs from DGX via REST API
├── outputs/
│   ├── metrics_summary.json             # Verified v1.0 baseline metrics
│   ├── triage_explorer.html             # Self-contained interactive graph explorer
│   └── sample_checklists/               # Plain-English offline remediation checklists
├── PROGRESS.md                          # Hour-by-hour sprint tracker
└── LIMITATIONS.md                       # v1.0 scope boundaries & v2.0 upgrade plan
```

---

## Quickstart (Reproducible Pipeline)

```bash
# 1. Smoke-test SBOM extraction (1 container), then run all 8
bash src/01_collect_sboms.sh --smoke-test
bash src/01_collect_sboms.sh

# 2. Build offline SQLite vulnerability index & match SBOMs
python src/02_build_vuln_db.py

# 3. Compute cyber-physical graph risk scores & HTML explorer (air-gapped)
python src/03_graph_risk.py

# 4. Generate offline remediation checklists (smoke-test 1 CVE first, then Top-15)
python src/04_graphrag_slm.py --limit 1
python src/04_graphrag_slm.py --limit 15

# 5. Run historical CVE injection & hallucination audit benchmark
python src/05_benchmark_eval.py
```
