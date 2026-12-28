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

### 1. Large Models Still Need Fixed Safety Checks *(Priority: 10/10)* `[Verified by Testing]`
- **Problem identified:** In the `v3` run, `gpt-oss-120b` wrote `3` `apk add` steps that left out the offline option, and copied a stray version number into `3` checklists.
- **Impact:** A larger model does not always follow offline factory rules, so an engineer could follow an unclear step.
- **Potential fix:** Keep the online-command check on for every model size, and add an automatic retry when a draft fails it.

### 2. Small Language Model Prose Obedience & Prompt Hygiene Gap *(Priority: 10/10)* `[Verified by Testing]` `[Personal Opinion]`
- **Problem identified:** On my initial v1 single-prompt setup, `Llama-3.2-3B-Instruct` (CPU, `3.687 GB` RAM, `0` VRAM) trailed `Qwen3.8-27B-FP8` (GPU, `~33.8 GB` VRAM) heavily on prose cleanliness (**`6/15` vs `15/15`**) and mitigation variety (**`51.1%` vs `87.5%`**), because a hardcoded example version (`1.2.1`) and mixed fix/no-fix instructions caused leaks and recycled boilerplate. Three regular expression (regex) blind spots in `audit_prose_consistency()` also hid flaws on weaker models (`Phi-4-Mini`, `Qwen3.5-4B`) before hardening.
- **Impact:** Free-text errors can tell Operational Technology (OT) engineers to pin a vulnerable version, chase a non-existent patch, or read recycled boilerplate even when every structured field is exact.
- **Potential fix:** Add an automatic prose-gate retry loop, and widen the `NO_FIX_AVAILABLE` check slightly so clear polite phrasings (such as *"awaiting a verified patch"*) are accepted without letting false patch claims slip through.
- **Methodology:** I split `src/03_graphrag_slm.py` into separate Fix and No-Fix templates with no hardcoded example versions, patched the three regex blind spots in `src/04_eval_harness.py`, and re-ran the aligned `v2_final` Top-15 offline.
- **Results:** `Llama-3.2-3B-Instruct` jumped from **`40.0%`** to **`66.67%` ORR** (`11/15` clean prose, **`97.78%`** unique mitigations, `0` contradictory no-fix claims, `0` pinned vulnerable versions, and `0` `1.2.1` leaks), though **`4`** `unacknowledged_no_fix` rows remain on `Llama-3.2-3B` and **`6`** polite phrasings were flagged on `Gemma-4-E4B-it`.

### 3. Copied Facts and Missing Root Causes *(Priority: 9/10)* `[Verified by Testing]`
- **Problem identified:** Models copy the fix version they are given, even when it is wrong (see entry 12), and early checklists had no root cause for the flaw (`0/15` on `Llama-3.2-3B`).
- **Impact:** One wrong input can reach the engineer through every model.
- **Potential fix:** Check fix versions against signed offline package lists before the model writes, and add 2–3 line root-cause summaries.

### 4. Asset-Profile Truncation at `MAX_CONTEXT_ASSETS=3` Drops the 4th Asset *(Priority: 9/10)* `[Verified by Testing]` `[Cited Research]`
- **Problem identified:** In the `v2_final` and `v3` runs, both `Llama-3.2-3B-Instruct` asset misses (`13/15` complete; Rank #1 `musl` and Rank #2 `zlib`) dropped **`shopfloor-hmi`**—the exact 4th affected asset trimmed from the profile and path lists when `MAX_CONTEXT_ASSETS=3` (Context Recall `93.55%`, Es et al., *RAGAS*, EACL 2024, `arXiv:2309.15217`).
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

### 12. My Code, Not the Scanner, Caused the False `11.0.0` Fix *(Logged: 2026-12-28)*
- **What we saw:** `grype` suggested `22.23.4` for `node`, but `src/02_graph_risk.py` takes the first listed fix (`11.0.0`) and then copied it to `brotli-libs`, which has no listed fix; the first fix differs from the suggested one in `53` of `752` multi-fix matches across my `5` scan files.
- **Why it matters:** An engineer could be told to install a version that does not exist, and my earlier notes wrongly blame the scanner.
- **How to improve it later:** Use the scanner's suggested version, store fixes per package instead of per Common Vulnerabilities and Exposures (CVE) ID, then re-run the ranking and all model tests. Done on 2026-12-28: the code is fixed, and the ranking and all offline model tests were re-run (`outputs/v3/`).

### 13. "No Fix" Hides Fixes in Newer Base Images *(Logged: 2026-12-28)*
- **What we saw:** `6` of the `7` "no fix" alerts in my Top-15 have no fix in Alpine 3.18, but each has one in a newer Alpine release.
- **Why it matters:** My checklists tell the engineer to wait for the vendor, when the useful step is to plan a newer base image.
- **How to improve it later:** Add an offline Alpine security list and a third label, "fixed in a newer base image".
