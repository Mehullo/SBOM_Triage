# EdgeSBOM-Triage — 48-Hour Sprint Progress Tracker

**Target:** Verifiable **v1.0 Baseline** (8 industrial edge SBOMs, offline OSV/KEV/EPSS SQLite DB, NetworkX cyber-physical risk propagation, 2 quantised SLMs via `llama.cpp`, 6-CVE historical benchmark + deterministic hallucination audit).

---

## Current Status

* **Current Phase:** Hour 0 — Project Scaffolding Complete (Ready for Day 1, Hours 1–2: DGX Sandbox & SBOM Extraction)
* **Blockers:** None

---

## Milestone Checklist

| Block | Milestone | Status | Key Artifact(s) | Verified Metrics / Notes |
| :--- | :--- | :--- | :--- | :--- |
| **Setup (Hr 0)** | Repo scaffold, `jupyter-dgx` skill, schemas, asset profiles, DGX sync scripts | **Done** | `.agents/skills/jupyter-dgx/SKILL.md`, `data/asset_profiles.json`, `src/schemas.py`, `scripts/sync_to_dgx.py`, `scripts/pull_from_dgx.py` | All 8 v1.0 containers & $C_{\text{phys}}$ weights configured; `.env` gitignored |
| **Day 1 (Hrs 1–2)** | DGX sandbox `.venv`, local `syft`, extract 8 CycloneDX 1.5 SBOMs | Pending | `data/sboms/*.cdx.json` | Run `--smoke-test` on `alpine:3.18.4` first |
| **Day 1 (Hrs 3–4)** | Offline SQLite vuln DB (`OSV` + `KEV` + `EPSS`) & SBOM matching | Pending | `data/vuln_db/offline_vulns.db`, `matched_vulns.json` | Target: 300–1,500+ raw alerts |
| **Day 1 (Hrs 5–7)** | NetworkX cyber-physical graph, $R_{\text{prop}}(p)$ vs. CVSS baseline, HTML explorer | Pending | `src/03_graph_risk.py`, `outputs/triage_explorer.html` | Verify PLC Gateway CVEs outrank HMI CVEs |
| **Day 1 (Hr 8)** | `llama-cpp-python` setup, GGUF downloads, 1-CVE smoke test | Pending | `.cache/models/*.gguf` | Must pass GPU load gate first |
| **Day 2 (Hrs 9–11)** | GraphRAG SLM pipeline (Top-15 checklists, GPU + CPU-only latency) | Pending | `src/04_graphrag_slm.py`, `outputs/sample_checklists/` | `temperature=0.0, seed=42`, JSONL checkpointed |
| **Day 2 (Hrs 12–14)** | Historical 6-CVE benchmark & deterministic hallucination audit | Pending | `src/05_benchmark_eval.py`, `outputs/metrics_summary.json` | Precision/Recall/NDCG@10, Grounding % (GraphRAG vs. No-Graph) |
| **Day 2 (Hrs 15–16)** | Charts, README polish, 4-page technical report PDF | Pending | `README.md`, Matplotlib charts, Report PDF | Ready for Warwick application submission |

---

## Next Immediate Step

1. Sync scaffolded files to the remote DGX (`python scripts/sync_to_dgx.py --all`).
2. Initialize `Mehul/EdgeSBOM-Triage/.venv` and install `syft` into `Mehul/EdgeSBOM-Triage/bin/`.
3. Run the 1-container smoke test (`bash src/01_collect_sboms.sh --smoke-test`) before extracting all 8 edge SBOMs.
