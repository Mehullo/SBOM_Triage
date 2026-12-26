# Key Metrics & Decisions

A short, first-person summary of the verified numbers and design choices in **EdgeSBOM-Triage v1.0**.

*I used the help of AI to document my chain of thoughts in a clean manner and to write syntax for less commonly used code. All architectural decisions were mine.*

---

## Latest Verified Results *(ISA-95 Tiers: `1.00, 0.75, 0.50, 0.50, 0.25`)* `[Verified by Testing]`

| Metric | `R_prop` (Mine) | `VCS` (DG-VCP) | `CVSS-only` |
| :--- | :---: | :---: | :---: |
| **Top-15 Mean $C_{\text{phys}}$** | **`1.000`** | `0.917` | `0.633` |
| **Top-15 Low-$C_{\text{phys}}$ Alerts (`≤ 0.50`)** | **`0`** | `2` | `9` |
| **Top-15 Overlap vs. `R_prop`** | `15/15` | `9/15` | `5/15` |
| **Spearman Rank Correlation vs. `R_prop`** | `1.0000` | `0.8468` | `0.6523` |
| **Alert Fatigue Reduction** (`CVSS ≥ 7.0`, `C_phys ≤ 0.50`) | **`64.79%`** | — | `0%` |
| **CISA KEV `NDCG@10`** (`8` matched packages) | `0.1089` | — | `0.1776` |

- **Inventory:** `5` pinned edge containers | `2,707` raw Grype alerts | `2,877` graph nodes | `4,580` edges | `2,021` unique `(package, cve_id)` pairs attached (`100%` match).
- **Ranked packages:** **`274`** total | **`142`** Critical/High (`CVSS ≥ 7.0`).
- **SSVC buckets** (Stakeholder-Specific Vulnerability Categorization): **`Act`: `37`** (`13.5%`) | **`Attend`: `131`** (`47.8%`) | **`Track`: `106`** (`38.7%`).
- **Orphan ratio ($\rho(S)$, `arXiv:2607.22140`):** `plc-gateway` = **`0.8501`** (`sparse_unknown`, `448` fallback edges); the other 4 containers are healthy (`0.0072`–`0.0476`, `17` fallback edges total; **`465`** fallback edges overall).
- **Unit tests:** **`13 / 13` passed** (including an exact hand-calculated 3-node toy graph via `pytest.approx` and a flipped-sign check).
- **Step 4 CPU Evaluation (`Llama-3.2-3B-Instruct-Q4_K_M`, SHA-256 `6c1a2b41...`, `0` VRAM):**
  - Schema Validity: **`100.0%` (`15/15`)** for both Graph-Retrieval-Augmented Generation (GraphRAG) and No-Graph.
  - Field Hallucination Rate: **`0.0%` (`0/15`)** GraphRAG vs **`100.0%` (`15/15`)** No-Graph (`0` false positives eliminated between `raw_baseline` and `improved`).
  - Latency / Speed / RAM: GraphRAG **`15.004 / 14.520 / 16.409 s`** (TTFT `2.029 s`, `19.17 / 16.62 tok/s`, `3.687 GB`); No-Graph **`24.543 / 24.238 / 26.600 s`** (TTFT `10.977 s`, `14.04 / 7.73 tok/s`, `3.574 GB`).
  - Prose audit: **`9/15`** GraphRAG rows flagged (`4` contradictory no-fix, `2` pinned vulnerable, `2` latest version, `1` stray `1.2.1`); **`1/15`** No-Graph stray version.
  - Downgrade check: Rank #13 (`CVE-2026-111497`, `node@16.20.2` → `11.0.0`) flagged `SUSPECT_ADVISORY_DOWNGRADE`.
  - Shared-GPU load gate: `skipped_shared_gpu_busy` (**`14`** active jobs, **`78.22 / 89.0 GB`** / `80100 / 91136 MiB` used > `50 GB` gate, `enable_thinking=False`).
- **Consumer Laptop Benchmark (`Llama-3.2-3B-Instruct-Q4_K_M`, SHA-256 `6c1a2b41...`, `llama.cpp b13723`, Top-3 GraphRAG alerts, Ryzen 7 7840HS / `15.29 GB` RAM / RTX 4050 `6,141 MiB` VRAM):**
  - **CPU (`-ngl 0`, `n_threads=8`):** **`3/3` (`100.0%`)** valid | mean TTFT **`6.102 s`** | mean latency **`26.908 s`** (`p50`: `26.228 s`, `p95`: `31.148 s`) | **`13.68` gen tok/s** (`10.90` overall) | peak RAM **`3.767 GB`** | **`0 MiB`** VRAM delta (~`6.7 min` for Top-15).
  - **RTX 4050 CUDA (`-ngl 99`):** **`3/3` (`100.0%`)** valid | mean TTFT **`0.345 s`** (**`17.7×` faster**) | mean latency **`4.871 s`** (`p50`: `4.977 s`, `p95`: `5.258 s`, **`5.5×` faster**) | **`61.74` gen tok/s** (`58.84` overall, **`4.5×` faster**) | peak RAM **`2.671 GB`** | **`2,289 MiB`** VRAM delta (~`73 s` for Top-15).

---

## Core Design Decisions (Priority-Ordered)

1. **Priority: 10/10 — Offline Triage & Zero-Trust Inputs** `[Verified by Testing]` / `[Personal Opinion]`
   - **Problem identified:** Live enrichment calls and online repair commands break the offline factory guarantee.
   - **Impact:** A plant without internet access cannot safely run tools that reach external servers.
   - **Potential fix:** Snapshot Software Bill of Materials (SBOM) files and vulnerability reports once, then run all scoring and explanations completely offline.
   - **Methodology & results:** I ran `syft` (CycloneDX 1.5, no `--enrich`) and `grype` once to save static JSONs; Step 2, Step 3, and Step 4 made **0** external web calls and had **0** online-command violations.

2. **Priority: 9/10 — Clean Package Matching & Normalisation** `[Verified by Testing]`
   - **Problem identified:** Scanner outputs mix Common Vulnerability Scoring System (CVSS) v2/v3 scores and leave empty fix lists (`[]`).
   - **Impact:** Mixed score versions skew rankings and blank fix fields confuse downstream language models.
   - **Potential fix:** Match strictly by normalised Package URL (`purl`), prefer CVSS v3.x (v2 fallback only), and normalise empty fixes to `"NO_FIX_AVAILABLE"`.
   - **Methodology & results:** Achieved **100%** matching (`2,021` unique `(package, cve_id)` pairs attached cleanly to the graph).

3. **Priority: 9/10 — Prose Audit & Downgrade Guardrails** `[Verified by Testing]`
   - **Problem identified:** Field-only checks miss contradictory upgrade prose and upstream downgrade bugs like `node@16.20.2` → `11.0.0`.
   - **Impact:** Valid JSON can still pass unsafe instructions to an Operational Technology (OT) engineer.
   - **Potential fix:** Add deterministic prose-consistency and version-order checks inside `src/04_eval_harness.py`.
   - **Methodology & results:** Caught **9/15** GraphRAG prose issues, **1/15** No-Graph stray version, and Rank #13 (`CVE-2026-111497`) as `SUSPECT_ADVISORY_DOWNGRADE`.

4. **Priority: 8/10 — Cycle-Safe, Container-Scoped Graph Traversal** `[Verified by Testing]`
   - **Problem identified:** Real operating system package graphs contain cycles and share package names across machines.
   - **Impact:** Naive traversal can loop forever or bleed versions from one container into another.
   - **Potential fix:** Traverse `G.reverse()` with `nx.single_source_shortest_path_length()` inside per-container views.
   - **Methodology & results:** Zero infinite loops, zero cross-container leakage, and **13/13** `pytest` checks passed.

5. **Priority: 8/10 — Fail-Safe Handling for Sparse SBOMs** `[Cited Research]` / `[Verified by Testing]`
   - **Problem identified:** Missing dependency edges leave orphan packages detached from their container root.
   - **Impact:** Unattached packages would score `0.0` and silently hide critical bugs.
   - **Potential fix:** Attach orphans with `edge_source="fallback_container_membership"`; for orphan ratio $\rho > 0.50$, apply `d_eff = 1`, `LOW_SPARSE_SBOM`, and an SSVC `Attend` floor.
   - **Methodology & results:** Added `465` fallback links (`448` in `plc-gateway`, $\rho = 0.8501$) so zero known bugs dropped to `0.0`.

6. **Priority: 7/10 — Anchored, Stable Scoring Parameters** `[Cited Research]` / `[Verified by Testing]`
   - **Problem identified:** Arbitrary formula weights can cause unstable rankings when tweaked slightly.
   - **Impact:** Fragile rankings reduce trust during security reviews.
   - **Potential fix:** Anchor $\gamma = 0.85$ (PageRank standard), $\alpha = 0.15$ (gentle hub boost), and $\lambda = 0.70$ (DG-VCP paper), then run sensitivity checks.
   - **Methodology & results:** High stability confirmed (`γ = 0.70`: `10/10` overlap, `Spearman = 0.9856`; `γ = 0.50`: `8/10` overlap, `Spearman = 0.9467`).

7. **Priority: 6/10 — Provenance Binding & Real MIG Telemetry** `[Verified by Testing]`
   - **Problem identified:** Stale model labels and a hard-coded GPU fallback total drifted from actual run metadata.
   - **Impact:** Mismatched metadata weakens reproducibility audits.
   - **Potential fix:** Stamp exact `model_key`, `model_name`, and SHA-256 weight hashes into JSONL rows and parse raw MIG MiB values.
   - **Methodology & results:** Both JSONLs stamped with `model_key: "llama32_3b"` and SHA-256 `6c1a2b41...` (`0` inference); MIG reading fixed to **`78.22 / 89.0 GB`** (`80100 / 91136 MiB`).
