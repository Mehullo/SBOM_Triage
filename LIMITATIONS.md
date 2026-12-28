# Limitations & Future Ideas

A short list of the main gaps in **EdgeSBOM-Triage** and the key improvements needed to make the system production-ready for industrial edge networks.

## Equipment Used
- **Shared server:** Intel Xeon Platinum 8570 Central Processing Unit (CPU) with `2.0 TiB` Random Access Memory (RAM) for offline testing, plus a shared NVIDIA B200 Graphics Processing Unit (GPU) slice used only for large-model ceiling runs and LLM-as-a-judge scoring (stopped cleanly afterwards).
- **Consumer laptop:** AMD Ryzen 7 7840HS (`15.29 GB` RAM) and NVIDIA RTX 4050 (`6,141 MiB` Video RAM [VRAM]) for realistic shop-floor speed checks.
- **Software stack:** Offline Python environment running `llama.cpp` (4-bit quantised models), Anchore `syft`, `grype`, and `NetworkX`.

> **AI-Use Disclosure:** I used the help of AI to document my chain of thoughts in a clean manner and to write syntax of not commonly used code. The architectural decisions were up to me.

## Evidence Labels
- **`[Verified by Testing]`** — directly measured in my scripts, benchmarks, or test suite.
- **`[Cited Research]`** — drawn from published papers or industry standards.
- **`[Personal Opinion]`** — my own engineering judgement, scoping choice, or future plan.

---

### 1. Large Models Still Break Air-Gap Rules Without Hard Safety Gates *(Priority: 10/10)* `[Verified by Testing]`
- **Problem identified:** On my refreshed `v2_final` Top-15 alerts (`outputs/v2_final_comparison.json`), `openai/gpt-oss-120b` (`66.23 GiB` VRAM) produced **`7`** forbidden online-command violations (dropping to **`40.0%`** Operator-Ready Rate [ORR]), and `Qwen3.8-27B-FP8` produced **`1`** (`60.0%` ORR), whereas CPU `Llama-3.2-3B-Instruct` (`66.67%` ORR) and `Gemma-4-E4B-it` (`53.33%` ORR) both had **`0`** online-command violations.
- **Impact:** Raw model size (`120B`) does not guarantee obedience to air-gapped factory safety rules—without automated checks, a giant model can still tell an engineer to run online package commands on an isolated gateway.
- **Potential fix:** Keep `ONLINE_COMMAND_PATTERNS` blocking enabled as a mandatory Stage 1 gate in front of every model size, and add an automatic retry loop whenever a draft triggers an online-command flag.

### 2. Small Language Model Prose Obedience & Prompt Hygiene Gap *(Priority: 10/10)* `[Verified by Testing]` `[Personal Opinion]`
- **Problem identified:** On my initial v1 single-prompt setup, `Llama-3.2-3B-Instruct` (CPU, `3.687 GB` RAM, `0` VRAM) trailed `Qwen3.8-27B-FP8` (GPU, `~33.8 GB` VRAM) heavily on prose cleanliness (**`6/15` vs `15/15`**) and mitigation variety (**`51.1%` vs `87.5%`**), because a hardcoded example version (`1.2.1`) and mixed fix/no-fix instructions caused leaks and recycled boilerplate. Three regular expression (regex) blind spots in `audit_prose_consistency()` also hid flaws on weaker models (`Phi-4-Mini`, `Qwen3.5-4B`) before hardening.
- **Impact:** Free-text errors can tell Operational Technology (OT) engineers to pin a vulnerable version, chase a non-existent patch, or read recycled boilerplate even when every structured field is exact.
- **Potential fix:** Add an automatic prose-gate retry loop, and widen the `NO_FIX_AVAILABLE` check slightly so clear polite phrasings (such as *"awaiting a verified patch"*) are accepted without letting false patch claims slip through.
- **Methodology:** I split `src/03_graphrag_slm.py` into separate Fix and No-Fix templates with no hardcoded example versions, patched the three regex blind spots in `src/04_eval_harness.py`, and re-ran the aligned `v2_final` Top-15 offline.
- **Results:** `Llama-3.2-3B-Instruct` jumped from **`40.0%`** to **`66.67%` ORR** (`11/15` clean prose, **`97.78%`** unique mitigations, `0` contradictory no-fix claims, `0` pinned vulnerable versions, and `0` `1.2.1` leaks), though **`4`** `unacknowledged_no_fix` rows remain on `Llama-3.2-3B` and **`6`** polite phrasings were flagged on `Gemma-4-E4B-it`.

### 3. Stale Scanner Fixes & Missing Root-Cause Context *(Priority: 9/10)* `[Verified by Testing]`
- **Problem identified:** `grype` reported `fixed_version: "11.0.0"` on `CVE-2026-111497` for both `node@16.20.2` (Rank #13) and `brotli-libs@1.0.9-r14` (Rank #4), whereas live-web `Claude Sonnet 5.6 Med` confirmed real upstream fixes (`22.23.4 / 24.22.1 / 26.12.1` for `node` and `1.2.1` for `brotli`). `grype` also marked **`7`** rows `NO_FIX_AVAILABLE` where upstream or Alpine fixes exist, and early offline subgraphs carried no Common Vulnerabilities and Exposures (CVE) advisory summary (`0/15` root causes on `Llama-3.2-3B`).
- **Impact:** Strict grounding stops invented fields, but it also copies broken scanner downgrades verbatim and denies engineers feature-level root-cause advice when no packaged patch exists.
- **Potential fix:** Cross-check `grype` patch versions against signed offline distribution advisories before inference, and bundle richer 2–3 line offline CVE root-cause summaries in each Graph-Retrieval-Augmented Generation (GraphRAG) context block.
- **Methodology:** I added `check_fix_version_order()` pre-inference downgrade gating and offline 1-line CVE summaries to `src/03_graphrag_slm.py` and `src/04_eval_harness.py`.
- **Results:** The gate automatically flagged `node@16.20.2 → 11.0.0` as `SUSPECT_ADVISORY_DOWNGRADE` before generation, so all 4 `v2_final` models passed the downgrade gate cleanly (`0` downgrade advice emitted).

### 4. Asset-Profile Truncation at `MAX_CONTEXT_ASSETS=3` Drops the 4th Asset *(Priority: 9/10)* `[Verified by Testing]` `[Cited Research]`
- **Problem identified:** On `v2_final` `Llama-3.2-3B-Instruct`, both asset-completeness misses (`13/15` `assets_complete`; Rank #1 `musl` and Rank #2 `zlib`) dropped **`shopfloor-hmi`**—the exact 4th affected asset trimmed from the profile and path lists when `MAX_CONTEXT_ASSETS=3` (Context Recall `93.55%`, Es et al., *RAGAS*, EACL 2024, `arXiv:2309.15217`).
- **Impact:** Even when the missing asset name appears in the header line, small `3B` models copy only assets that have a full profile and dependency path, which can hide an impacted shop-floor screen from engineers.
- **Potential fix:** Raise the default `MAX_CONTEXT_ASSETS` from `3` to `4` (or match the fleet size for small plants), which adds only ~`5` prompt tokens (`918.2 → 923.1` tokens in my context sweep) and raises Context Recall to `100%`.

### 5. Missing Real-World Exploit Feeds (KEV & EPSS) *(Priority: 8/10)* `[Cited Research]` `[Verified by Testing]`
- **Problem identified:** Against **`1,867`** Cybersecurity and Infrastructure Security Agency (CISA) Known Exploited Vulnerabilities (KEV) entries (**`8`** matched packages in my corpus), my baseline graph score `R_prop` (`gamma=0.85, alpha=0.15`) achieved **`NDCG@10 = 0.1776`** (`2/8` KEV packages in Top-10, tying Common Vulnerability Scoring System [CVSS]-only at `0.1776`, and up from `0.1089` before my `npm` path fix).
- **Impact:** Static CVSS scores and graph links alone cannot tell whether attackers are actively exploiting a flaw in the wild today.
- **Potential fix:** Fold signed offline KEV and Exploit Prediction Scoring System (EPSS) snapshots into the starting vulnerability score during the input snapshot phase.

### 6. Strict Schema Blocks Honest Abstention *(Priority: 8/10)* `[Verified by Testing]`
- **Problem identified:** In the No-Graph test, `GPT-6 Luna` honestly returned `affected_assets: []` and `"UNKNOWN"` versions, which failed `min_length=1` in `src/schemas.py`. By contrast, grammar-constrained `Llama-3.2-3B` filled every required field by inventing fake assets and patch versions.
- **Impact:** Forcing an offline Small Language Model (SLM) to always fill every field rewards confident guessing over safe abstention when Software Bill of Materials (SBOM) or CVE evidence is missing.
- **Potential fix:** In schema v2.0, allow `"UNKNOWN"` and `min_length=0` (with an optional `abstain_reason` field) so offline models can decline to answer safely when evidence is absent.

### 7. Hand-Picked Physical Criticality Weights ($C_{\text{phys}}$) *(Priority: 8/10)* `[Cited Research]` `[Personal Opinion]`
- **Problem identified:** My physical criticality weights ($C_{\text{phys}}$: `1.00`, `0.75`, `0.50`, `0.50`, `0.25`) are coarse hand-picked International Society of Automation (ISA)-95 tiers, and my decay/aggregation settings ($\gamma = 0.85$, $\alpha = 0.15$) were chosen by design rather than measured from real factory downtime costs.
- **Impact:** Equal tiers (`0.50`) hide cost gaps between machines, and different weight shapes could reorder borderline alerts.
- **Potential fix:** Calibrate continuous $C_{\text{phys}}$ weights and test alternate scoring formulas with industrial manufacturing engineers before production rollout.

### 8. Static Dependency Graphs & Remaining Orphan Packages *(Priority: 7/10)* `[Verified by Testing]`
- **Problem identified:** Default container scans initially left **`465`** orphan packages across `5` containers, with `plc-gateway` holding **`448/527`** orphans (orphan ratio **`0.8501`**) because `519` `npm` packages listed `package.json` paths with zero declared dependency edges. Even after path inference, **`22`** orphan packages remain and the graph is static rather than runtime-verified.
- **Impact:** Missing edges hide true package depth, and static graphs cannot distinguish loaded libraries from unused files on disk.
- **Potential fix:** Parse full lockfiles (`package-lock.json`, Python metadata) and add runtime reachability signals in v2.0 to remove the remaining `22` orphans and filter dead code.
- **Methodology:** I added `inferred_npm_path` edge extraction from `/node_modules/` paths in `src/02_graph_risk.py` and re-ran `pytest`.
- **Results:** Inferring **`515`** `npm` edges dropped `plc-gateway`'s orphan ratio from **`0.8501` to `0.0095`** (`5/527` orphans) and cut total fallback edges from `465` to **`22`** (`5` in `plc-gateway`, `10` in `vision-defect-ai`, `4` in `shopfloor-hmi`, `2` in `ts-historian`, `1` in `mqtt-broker`), moving all `5/5` containers to `ok_for_reachability`.

### 9. Consumer Hardware Latency Gap *(Priority: 7/10)* `[Verified by Testing]` `[Personal Opinion]`
- **Problem identified:** My fastest CPU runs used server-grade Xeon memory bandwidth (`15.004 s` mean, `2.029 s` Time to First Token [TTFT], `3.687 GB` RAM on `Llama-3.2-3B-Instruct`). On my consumer laptop (`AMD Ryzen 7 7840HS`, `15.29 GB` RAM), the same CPU run (`n_threads=8`, `0` VRAM) slowed to **`26.908 s`** mean latency (`6.102 s` TTFT, `13.68 tok/s`, `3.767 GB` RAM—about `6.7 min` for Top-15), whereas the laptop `RTX 4050` CUDA run (`2,289 MiB` VRAM delta) dropped to **`4.871 s`** (`0.345 s` TTFT, `61.74 tok/s`).
- **Impact:** Real shop-floor PCs have fewer cores and slower memory bandwidth than datacentre servers, so bulk CPU-only scans of hundreds of alerts will take noticeably longer.
- **Potential fix:** Shorten the system prompt below `250` tokens, enable Key-Value (KV) prefix caching, and benchmark across 4–8 core industrial mini-PCs.

### 10. Scanner Data Quirks & Audit Fragility *(Priority: 6/10)* `[Verified by Testing]`
- **Problem identified:** Newer `syft` versions default to CycloneDX 1.7 (and `--enrich` calls the internet), `grype` mixes CVSS v2/v3 scores with empty `fix.versions: []`, and naive keyword checks false-flagged `"hmi"` inside valid firewall advice on `libexpat` (Rank #10).
- **Impact:** Format drift, hidden web calls, and brittle text checks can silently break offline pipelines or miscount errors.
- **Potential fix:** Add CVSS v4.0 support and expand prefix/alias unit tests as scanner schemas evolve.
- **Methodology:** I pinned CycloneDX 1.5 with enrichment disabled, added CVSS v3.x-first selection, normalised missing fixes to `"NO_FIX_AVAILABLE"`, and added normalised alias checks in `src/04_eval_harness.py`.
- **Results:** Verified exact 1-to-1 integrity (**`2,021`** `HAS_VULN` edges matching `2,021` unique `(package, cve_id)` pairs) and removed the `"hmi"` false positive (`34/34` `pytest` passing).

### 11. Prototype Scale & Future Agentic Graph Lookup (`KG-Agent`) *(Priority: 5/10)* `[Personal Opinion]` `[Cited Research]`
- **Problem identified:** This v1.0 baseline covers `5` pinned containers (`4,654` edges), 4-bit quantised models, and automated audits without human operator trials. Fixed-hop `NetworkX` lookup is instant at this scale, so an agentic graph loop is not needed yet.
- **Impact:** It proves offline feasibility cleanly, but larger factory fleets (dozens of containers and tens of thousands of nodes) could exceed fixed-hop lookup, and operator trust still needs real-world validation.
- **Potential fix:** Expand to 15–20 industrial edge containers, evaluate an autonomous agentic graph parser inspired by **KG-Agent** (Jiang et al., *arXiv:2402.11163*, 2024) for larger graphs, and test checklist clarity with UK OT engineers.
