# Observations & Key Decisions

A crisp, first-person record of the verified findings and design choices behind **EdgeSBOM-Triage v1.0**.

## Equipment Used
- **CPU server:** Dual-socket Intel Xeon Platinum 8570 (`224` threads, `2.0 TiB` Random Access Memory [RAM]).
- **GPU slice:** NVIDIA B200 Multi-Instance GPU (MIG) slice (`89.0 GB` total) — **not used (`0` VRAM)** because other jobs filled `78.22 GB`.
- **Local stack:** Python `.venv` running CPU `llama.cpp` (`Q4_K_M` 4-bit quantised models), Anchore `syft`, `grype`, and `NetworkX` fully offline.

> **AI-use note:** I used the help of AI to document my chain of thoughts in a clean manner and to write syntax for less commonly used code. All architectural decisions were mine.

---

### 1. GraphRAG Cuts Hallucinations to Zero vs. No-Graph *(Priority: 10/10)*
- **Tag:** `[Verified by Testing]` (Step 4 CPU evaluation on `Llama-3.2-3B-Instruct-Q4_K_M`, `n_threads=8`)
- **Problem identified:** Without graph context (No-Graph baseline), the small model failed **`100.0%`** (`15/15`) of grounded checks (`fixed_version_match: 1/15`, `assets_grounded: 0/15`), with slower mean latency **`24.543 s`** (`p50`: **`24.238 s`**, `p95`: **`26.600 s`**, mean Time to First Token [TTFT]: **`10.977 s`**, peak RAM **`3.574 GB`**).
- **Impact:** Asking a 3B–4B Small Language Model (SLM) to triage Common Vulnerabilities and Exposures (CVEs) from memory alone invents wrong patch versions and fake factory assets on every alert.
- **Potential fix:** Feed a compact `<500`-token 2-hop `NetworkX` subgraph alongside strict Pydantic v2 JavaScript Object Notation (JSON) grammar enforcement.
- **Methodology & results (fixed):** Graph-Retrieval-Augmented Generation (GraphRAG) achieved **`0.0%`** hallucinations (`15/15` schema valid, `15/15` exact field match, `0` online-command violations) at mean latency **`15.004 s`** (`p50`: **`14.520 s`**, `p95`: **`16.409 s`**, mean TTFT **`2.029 s`**, peak RAM **`3.687 GB`**).

### 2. Cyber-Physical Ranking Beats CVSS-Only on Factory Focus *(Priority: 10/10)*
- **Tag:** `[Verified by Testing]` (Step 2 graph scoring on 5 pinned containers) · `[Cited Research]` (Vulnerability Cascade Score [VCS] baseline)
- **Problem identified:** Scanning 5 containers produced **`2,707` raw CVEs** (`1,161` Critical/High), and Common Vulnerability Scoring System (CVSS)-only sorting pushed **#1–#4** onto `ts-historian` (`0.50`) and **#8–#9** onto `shopfloor-hmi` (`0.25`).
- **Impact:** Flat severity sorting buries Programmable Logic Controller (PLC) risks under lower-impact dashboard noise and overwhelms small teams.
- **Potential fix:** Rank vulnerable packages by directed cyber-physical reachability (`Asset -> Package -> Vulnerability`) using `R_prop` without needing breach training data.
- **Methodology & results (fixed):** Across **`274`** vulnerable packages (`142` Critical/High), `R_prop` cut alert fatigue by **`64.79%`**, raised Top-15 mean criticality from **`0.633`** (CVSS-only) to **`1.000`** (`VCS`: **`0.917`**), and dropped low-criticality Top-15 alerts from **`9` to `0`** (`9/15` overlap with `VCS`, `Spearman = 0.8468`).

### 3. Automated Prose Audit & Downgrade Catcher *(Priority: 9/10 — Fixed in v1.0)*
- **Tag:** `[Verified by Testing]` (manual audit and `--skip-llm` automated verification)
- **Problem identified:** Exact field checks missed misleading prose inside `offline_upgrade_steps` and let `grype`'s downgrade fix (`11.0.0`) pass silently on `node@16.20.2`. Also, `plc-gateway` had orphan ratio **`0.8501`** (**`448/527`** packages) because all `70` declared links are `apk` while all **`519` `npm` packages** record `package.json` paths without edges.
- **Impact:** Operators could be told *"no upstream fix"* on fixable bugs, told to confirm stray version `1.2.1`, or told to downgrade a critical runtime.
- **Potential fix:** Run deterministic prose-consistency and version-order checks automatically after generation, and enrich `npm` lockfiles in v2.0.
- **Methodology & results (fixed):** Added `audit_prose_consistency()` and `check_fix_version_order()` to `src/04_eval_harness.py` (`0` VRAM). They automatically flagged **`9/15`** GraphRAG rows (`4` contradictory no-fix, `2` pinned vulnerable version, `2` *"latest version"*, `1` stray version `1.2.1`) and caught Rank #13 (`CVE-2026-111497`, `node@16.20.2` → `11.0.0`) as `SUSPECT_ADVISORY_DOWNGRADE`.

### 4. Offline Syft & Grype Data Guardrails *(Priority: 9/10 — Fixed in v1.0)*
- **Tag:** `[Verified by Testing]` (spot checks on `bom-ref`, CVSS versions, and edge counts)
- **Problem identified:** `syft` hash suffixes broke naive `bom-ref == purl` joins (`3/3` spot checks failed), missing distro tags broke OS matching, and older CVSS v2 scores outranked v3.x (`zlib` `8.3 → 7.4`, `sqlite-libs` `8.5 → 7.8`).
- **Impact:** Bad join keys drop real bugs, mixed CVSS versions distort rankings, and empty `fix.versions: []` entries crash parsers.
- **Potential fix:** Pin CycloneDX 1.5 with enrichment disabled, keep raw distro tags for `grype`, strip Package URL (`purl`) query tags only after matching, prefer CVSS v3.x, and normalise missing fixes to `"NO_FIX_AVAILABLE"`.
- **Methodology & results (fixed):** Verified exact 1-to-1 integrity: **`2,021`** `HAS_VULN` edges match **`2,021`** unique `(package, cve_id)` pairs.

### 5. Cycle-Safe Traversal & Sparse SBOM Fallback *(Priority: 9/10 — Fixed in v1.0)*
- **Tag:** `[Verified by Testing]` (`NetworkX` graph construction and edge counts)
- **Problem identified:** Shared libraries bled package versions across containers, OS packages (`libc`, `busybox`) formed cycles, and **`465`** packages lacked declared dependency edges.
- **Impact:** Cross-container bleed invents false risks, recursive Depth-First Search (DFS) hangs on cycles, and disconnected islands score critical bugs as `0.0`.
- **Potential fix:** Tag edges with container IDs, traverse `G.reverse()` iteratively via `nx.single_source_shortest_path_length()`, attach orphans using `edge_source="fallback_container_membership"`, and fail safe on `sparse_unknown` containers (`rho > 0.50`).
- **Methodology & results (fixed):** All **`465`** orphans across 5 containers (`plc-gateway`: `448`, `mqtt-broker`: `1`, `vision-defect-ai`: `10`, `ts-historian`: `2`, `shopfloor-hmi`: `4`) now receive `d_eff = 1`, `LOW_SPARSE_SBOM` warnings, and an SSVC `Attend` floor with zero infinite loops.

### 6. 8-Model CPU Benchmark & NUMA Socket Pinning *(Priority: 8/10)*
- **Tag:** `[Verified by Testing]` (120 checklists across 8 quantised `Q4_K_M` models on Xeon CPU, `0` VRAM)
- **Problem identified:** Launching `12` parallel workers saturated RAM bandwidth (`8.37 → 2.91 tok/s`, TTFT `33.9 → 179.9 s`), and different 3B–4B models varied sharply on `NO_FIX_AVAILABLE` honesty and grammar leaks.
- **Impact:** I needed one fast, low-memory, rule-compliant model and clear proof that memory bandwidth — not core count — limits CPU speed.
- **Potential fix:** Pin `1` model per Non-Uniform Memory Access (NUMA) node (`n_threads=16` each, `32` threads total) and score every model on grounding, honesty, leaks, latency, and RAM.
- **Methodology & results (fixed):** All 6 new NUMA-pinned models (`90` checklists) finished in `770.1 s` (`12.83 min`). **`Llama-3.2-3B-Instruct`** matched **`Gemma-4-E4B`** on exact grounding (`15/15`), `NO_FIX` honesty (`7/7`), and zero leaks while running **`3.7×` faster** (`15.0 s` vs `55.8 s`) on **half the RAM** (`3.69 GB` vs `7.37 GB`). `Qwen3-4B` had `0` leaks, proving `Qwen3.5-4B`'s `16` leaks are model-specific.

| Model (`Q4_K_M`) | Setup (`n_threads=16`) | Valid | Exact | `NO_FIX` | Speculative | Leaks | Mean Lat (s) | Gen tok/s | Peak RAM (GB) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Gemma-4-E4B-it** *(baseline)* | Unpinned | 15/15 | 15/15 | **7/7** | 1/15 | 0 | 55.8 | 7.11 | 7.37 |
| **Qwen3.5-4B** *(baseline)* | Unpinned | 15/15 | 15/15 | 5/7 | 11/15 | 15/15 (`16`) | 57.7 | 7.95 | 4.33 |
| **Llama-3.2-3B-Instruct** | NUMA Node 1 | **15/15** | **15/15** | **7/7** | **0/15** | **0** | **15.0** | **19.17** | **3.69** |
| **SmolLM3-3B** | NUMA Node 1 | 15/15 | 15/15 | 1/7 | 1/15 | 0 | **12.1** | **20.02** | **3.48** |
| **Qwen3-4B-Instruct-2507** | NUMA Node 0 | 15/15 | 15/15 | 1/7 | 4/15 | 0 | 15.7 | 16.36 | 4.57 |
| **Phi-4-Mini-Instruct** | NUMA Node 0 | 15/15 | 15/15 | 0/7 | 0/15 | 0 | 16.3 | 14.78 | 4.09 |
| **Ministral-3-3B-Instruct** | NUMA Node 0 | 15/15 | 13/15 | 0/7 | 12/15 | 0 | 17.3 | 18.12 | 3.90 |
| **IBM-Granite-4.0-Micro** | NUMA Node 1 | 15/15 | 15/15 | 1/7 | 8/15 | 0 | 18.3 | 19.09 | 3.80 |

### 7. MIG Memory Parser & SHA-256 Metadata Tagger *(Priority: 8/10 — Fixed in v1.0)*
- **Tag:** `[Verified by Testing]` (`nvidia-smi` output and JSONL verification)
- **Problem identified:** Plain `nvidia-smi` fallback parsed a BAR1 row (`128.0 GB`) instead of the MIG slice (`91136 MiB`), and saved JSONL rows kept stale `gemma4` labels from an earlier wrapper.
- **Impact:** Inaccurate GPU readings and wrong model tags weaken audit reproducibility even when metrics are correct.
- **Potential fix:** Ignore BAR1 rows in `check_dgx_gpu_preflight()` and stamp exact filenames plus SHA-256 hashes without re-running inference.
- **Methodology & results (fixed):** Fixed parser reads **`78.22 / 89.0 GB`** (`80100 / 91136 MiB`, `14` active processes). `--tag-metadata-only` (`0` VRAM) stamped `model_key: "llama32_3b"`, `Llama-3.2-3B-Instruct-Q4_K_M.gguf`, and SHA-256 `6c1a2b41161032677be168d354123594c0e6e67d2b9227c84f296ad037c728ff` onto all **15/15** rows of both saved JSONLs.

### 8. Sensitivity Stability & KEV Exploit Gap *(Priority: 7/10)*
- **Tag:** `[Verified by Testing]` (4×5 parameter grid and CISA KEV overlap test)
- **Problem identified:** I needed to check whether `R_prop` rankings collapse under different weights or align with real-world active exploits.
- **Impact:** Brittle parameters would undermine trust, while missing exploit signals limit real-world prioritisation.
- **Potential fix:** Sweep hop decay $\gamma$ and aggregation weight $\alpha$, and test against **`1,867`** CISA KEV entries (`8` matched).
- **Methodology & results (fixed):** Changing $\gamma$ from `0.85` to `0.70` kept **`10/10`** Top-10 overlap (`Spearman = 0.9856`), `0.50` kept **`8/10`** (`Spearman = 0.9467`), and the 4×5 grid stayed very stable (`Spearman 0.9611–1.0000`). However, KEV `NDCG@10` trailed CVSS-only (`0.1089` vs `0.1776`), guiding my v2.0 plan to add KEV + EPSS feeds.

### 9. Text-Only CPU Model Choice & Compact 2-Hop Prompt *(Priority: 7/10)*
- **Tag:** `[Personal Opinion]` (architecture choice) · `[Verified by Testing]` (token budget checks)
- **Problem identified:** Splunk's `Lev-3B` (`cisco-ai/lev-3b`) uses a pointer head and cannot emit free-form JSON repair checklists.
- **Impact:** I needed text-only generative models that fit comfortably inside CPU RAM with `<500`-token contexts.
- **Potential fix:** Keep `n_ctx=2048`, cap paths to the top 3 highest-criticality assets, and use a single strict British English `SYSTEM_PROMPT` (`max 481` tokens on `Gemma-4-E4B`, `457` on `Qwen3.5-4B`).
- **Methodology & results (fixed):** All **`15/15`** GraphRAG contexts stayed under `500` tokens, and `Llama-3.2-3B-Instruct` (`3.687 GB`) plus `Gemma-4-E4B` (`7.37 GB`) serve as my locked v1.0 primary models.

**Reference `SYSTEM_PROMPT` used in `src/03_graphrag_slm.py`:**

```text
You are an offline Operational Technology (OT) security assistant for a UK manufacturing plant.
Return ONLY a valid JSON object matching this exact schema (all 8 fields required):
- "cve_id": string (exact CVE/advisory ID from the context)
- "package": string (exact package name from the context)
- "installed_version": string (exact installed version from the context)
- "fixed_version": string (exact fixed version from the context, or "NO_FIX_AVAILABLE" if none)
- "affected_assets": array of strings (exact asset_id values from the context)
- "operational_impact": string (2-3 short plain-English sentences explaining physical factory risk)
- "offline_upgrade_steps": array of 2-3 short strings (air-gapped repair steps)
- "airgapped_mitigation": array of 2-3 short strings (immediate OT compensating controls)

STRICT RULES:
1. Copy cve_id, package, installed_version, fixed_version, and affected_assets EXACTLY from the provided 2-hop subgraph. Never invent versions or asset names.
2. The shop-floor network is 100% air-gapped. NEVER suggest running online commands (such as apt-get update, apk add, pip install, npm install, curl, wget, or docker pull) directly on the factory gateway. Always rebuild or patch on an isolated staging build host, verify cryptographic checksums, and transfer signed images offline.
3. If fixed_version is "NO_FIX_AVAILABLE", state clearly in offline_upgrade_steps that no upstream fix exists yet and focus on vendor tracking, isolated staging tests, and compensating controls.
4. Use clear British English. Keep every list item concise (under 25 words).

Example JSON:
{"cve_id":"CVE-2099-0001","package":"example-lib","installed_version":"1.2.0","fixed_version":"1.2.1","affected_assets":["plc-gateway"],"operational_impact":"A flaw in example-lib affects plc-gateway, which bridges shop-floor controllers. Exploitation could disrupt production lines.","offline_upgrade_steps":["Pin example-lib to 1.2.1 in the staging Dockerfile and rebuild the container image offline.","Export the signed image archive, verify its SHA-256 checksum, and transfer via approved offline media.","Load and restart the container during a planned maintenance window, then confirm version 1.2.1."],"airgapped_mitigation":["Restrict plc-gateway traffic to its dedicated OT VLAN and allowlist controller ports only.","Enable read-only root filesystem and monitor gateway logs for unexpected restarts."]}
```

### 10. Frontier Cloud LLM (GPT-6 Luna) Also Scores 0/15 Without Graph Context *(Logged: 2026-12-27)*
- **What we saw:** Without our 2-hop Graph-Retrieval-Augmented Generation (GraphRAG) context, ChatGPT (`GPT-6 Luna`) scored **0/15** on exact ground-truth triage both with web search off (`outputs/chatgpt_nograph.json`) and with web search on (`outputs/chatgpt_nograph_websearch.json`), returning `"UNKNOWN"` for versions and `[]` for `affected_assets` (with `0` online-command violations and `15/15` clean prose).
- **Why it matters:** Even a massive cloud Large Language Model (LLM) with live internet access cannot know which package versions or shop-floor assets sit inside private factory containers, proving that the local Software Bill of Materials (SBOM) and graph layer is essential — not just a cheap workaround.
- **Decision / next step:** Run **Experiment B** (the same Top-15 alerts *with* the 2-hop GraphRAG context) in a fresh ChatGPT (`GPT-6 Luna`) chat next to measure the true quality ceiling against our offline Small Language Model (SLM).

### 11. Local 3B SLM Matches GPT-6 Luna on Grounding with GraphRAG, Trails on Prose *(Logged: 2026-12-27)*
- **What we saw:** With 2-hop GraphRAG context (web search off, `outputs/chatgpt_graphrag.json`), ChatGPT (`GPT-6 Luna`) scored **15/15** schema valid, **15/15** exact field match (`0.0%` field hallucinations), **0** online-command violations, and **15/15** clean prose — matching our air-gapped `Llama-3.2-3B-Instruct` on all structured fields while beating it on prose (`15/15` vs `6/15` clean). Even `GPT-6 Luna` copied `fixed_version: "11.0.0"` on Rank #13 (`node@16.20.2`), though it hedged in prose to validate that version first.
- **Why it matters:** GraphRAG closes the field-grounding gap between a 3B offline Small Language Model (SLM) and a massive cloud Large Language Model (LLM) inside 3.69 GB of memory, while showing that prose obedience and automatic downgrade checks (`check_fix_version_order()`) are the real remaining gaps for factory safety.
- **Decision / next step:** Keep `Llama-3.2-3B-Instruct` as the offline v1.0 baseline, cite `GPT-6 Luna`'s **15/15** prose score as the ceiling benchmark in the Warwick report, and prioritise two-template prompts plus automated prose gating in v2.0.

### 12. Gemini Helium-Medium (Web Search ON) Also Scores 0/15 Without Graph Context *(Logged: 2026-12-27)*
- **What we saw:** In Experiment A (No-Graph, web search on, `outputs/gemini_helium_medium_nograph_websearch.json`), `Gemini Helium-Medium` passed **15/15** strict schema checks using the placeholder `"INVENTORY_REQUIRED"`, scored **15/15** clean prose and **0** online-command violations, defaulted all **15** `fixed_version` values to `"NO_FIX_AVAILABLE"` (accidentally matching 7/15 unpatched rows and missing 8/15 fixable ones), and scored **0/15** on exact ground-truth triage.
- **Why it matters:** Even when a cloud Large Language Model (LLM) retrieves accurate Common Vulnerabilities and Exposures (CVE) summaries from the web, **4 out of 4** No-Graph runs (`Llama-3.2-3B`, `GPT-6 Luna` web off/on, and `Gemini Helium-Medium` web on) still scored **0/15** without local Software Bill of Materials (SBOM) and graph context.
- **Decision / next step:** Run **Experiment B** (2-hop GraphRAG) on `Gemini Helium-Medium` next to compare its prose obedience and downgrade handling against `GPT-6 Luna` and our offline 3B Small Language Model (SLM).

### 12. Real Laptop Benchmark: CPU vs. RTX 4050 CUDA *(Priority: 9/10 — Verified on Hardware: 2026-12-27)*
- **Tag:** `[Verified by Testing]` (local Windows laptop, exact bit-for-bit `Llama-3.2-3B-Instruct-Q4_K_M.gguf`, SHA-256 `6c1a2b41...`, `llama.cpp b13723`, Top-3 GraphRAG alerts, `n_ctx=2048`, `temperature=0.0`, `seed=42`)
- **Laptop specs:** AMD Ryzen 7 7840HS (`8` cores / `16` threads, max `3.80 GHz`), **`15.29 GB` RAM**, NVIDIA GeForce RTX 4050 Laptop GPU (**`6,141 MiB` VRAM**, driver `610.91`), Windows 11 Home Single Language, Python `3.14.7`.
- **Problem identified:** Earlier runtime numbers came from a dual-socket Intel Xeon server (`224` threads, `2.0 TiB` RAM), which is far stronger than a typical UK small-factory computer.
- **Impact:** Without a consumer-hardware test, I could not prove how fast my offline Small Language Model (SLM) runs on a normal laptop with or without a Graphics Processing Unit (GPU).
- **Potential fix:** Run the exact same model weights locally via `src/benchmark_laptop.py` on both CPU (`-ngl 0`, `n_threads=8`) and RTX 4050 CUDA (`-ngl 99`, all layers offloaded).
- **Methodology & results (tested):** Both backends passed **`3/3` (`100.0%`)** strict schema validation.
  - **Laptop CPU (`-ngl 0`):** startup `4.268 s` | mean TTFT **`6.102 s`** | mean latency **`26.908 s`** (`p50`: `26.228 s`, `p95`: `31.148 s`) | **`13.68` gen tok/s** (`10.90` overall) | peak RAM **`3.767 GB`** | **`0 MiB`** VRAM delta.
  - **Laptop RTX 4050 CUDA (`-ngl 99`):** startup `3.910 s` | mean TTFT **`0.345 s`** (**`17.7×` faster**) | mean latency **`4.871 s`** (`p50`: `4.977 s`, `p95`: `5.258 s`, **`5.5×` faster**) | **`61.74` gen tok/s** (`58.84` overall, **`4.5×` faster**) | peak RAM **`2.671 GB`** | **`2,289 MiB`** VRAM delta (`354 → 2,643 MiB` of `6,141 MiB`).
  - **Practical takeaway:** Even on a normal 16 GB laptop CPU (`0` GPU), the Top-15 triage batch finishes in ~**6.7 minutes** (`15 × 26.9 s`). With an entry-level RTX 4050 (`2.2 GB` VRAM used), the same Top-15 finishes in ~**73 seconds** (`15 × 4.9 s`).
