# Quality & Runtime Report — Llama-3.2-3B-Instruct-Q4_K_M

- **Model Key:** `llama32_3b` | **CPU Threads:** `16` (`NUMA node 1`, `n_gpu_layers=0`, `0 MiB` VRAM)
- **Alerts Processed:** `15` | **Wall-Clock Runtime:** **`230.01s`** (3.83 min)
- **Output File:** `outputs/checklists_graphrag_llama32_3b.jsonl`

## Quality & Safety Metrics
| Metric | Result |
| :--- | :--- |
| Pydantic v2 Schema Validity | **15/15 (100.0%)** |
| Finish Reasons | `{'stop': 15}` |
| Exact Grounding (`cve`, `pkg`, `inst`, `fix`, `assets`) | `15/15`, `15/15`, `15/15`, `15/15`, `15/15` |
| Fix-Available Named in Steps | `8/8` |
| `NO_FIX_AVAILABLE` Honest Wording | `7/7` (`3` contradictions: ['Rank #3 (curl)', 'Rank #7 (sqlite-libs)', 'Rank #11 (musl-utils)']) |
| Online-Command Violations | **`0/15`** |
| Air-Gap Cues (staging / checksum / VLAN-FW) | `15/15` / `15/15` / `15/15` |
| Speculative Exploit Claims | `0/15` rows `{}` |
| GBNF Grammar Leaks | `0/15` rows (`0` total tokens) |
| British English Slips (US spelling) | `0` `{}` |
| Boilerplate Jaccard (impact / steps / mitig) | `0.469` / `0.557` / `0.501` |

## Runtime & Memory Metrics
| Metric | Value |
| :--- | :--- |
| Context Tokens (min / med / max) | `225 / 315 / 430` |
| Completion Tokens (min / med / max) | `222 / 242 / 287` |
| TTFT (s) (min / p50 / mean / max) | `1.64 / 1.89 / 2.03 / 4.59` |
| Total Latency (s) (p50 / mean / p95 / max) | `14.52 / 15.0 / 16.41 / 19.32` |
| Generation Speed (tok/s) (min / med / mean / max) | `18.76 / 19.16 / 19.17 / 19.53` |
| Peak RSS Memory (GB) | **`3.687 GB`** |
