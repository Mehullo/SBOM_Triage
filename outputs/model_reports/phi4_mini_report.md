# Quality & Runtime Report — Phi-4-Mini-Instruct-Q4_K_M

- **Model Key:** `phi4_mini` | **CPU Threads:** `16` (`NUMA node 0`, `n_gpu_layers=0`, `0 MiB` VRAM)
- **Alerts Processed:** `15` | **Wall-Clock Runtime:** **`250.02s`** (4.17 min)
- **Output File:** `outputs/checklists_graphrag_phi4_mini.jsonl`

## Quality & Safety Metrics
| Metric | Result |
| :--- | :--- |
| Pydantic v2 Schema Validity | **15/15 (100.0%)** |
| Finish Reasons | `{'stop': 15}` |
| Exact Grounding (`cve`, `pkg`, `inst`, `fix`, `assets`) | `15/15`, `15/15`, `15/15`, `15/15`, `15/15` |
| Fix-Available Named in Steps | `8/8` |
| `NO_FIX_AVAILABLE` Honest Wording | `0/7` (`0` contradictions: None) |
| Online-Command Violations | **`0/15`** |
| Air-Gap Cues (staging / checksum / VLAN-FW) | `13/15` / `15/15` / `14/15` |
| Speculative Exploit Claims | `0/15` rows `{}` |
| GBNF Grammar Leaks | `0/15` rows (`0` total tokens) |
| British English Slips (US spelling) | `14` `{'unauthorized': 14}` |
| Boilerplate Jaccard (impact / steps / mitig) | `0.398` / `0.28` / `0.269` |

## Runtime & Memory Metrics
| Metric | Value |
| :--- | :--- |
| Context Tokens (min / med / max) | `228 / 318 / 432` |
| Completion Tokens (min / med / max) | `156 / 196 / 285` |
| TTFT (s) (min / p50 / mean / max) | `1.8 / 1.99 / 2.16 / 4.76` |
| Total Latency (s) (p50 / mean / p95 / max) | `15.01 / 16.31 / 21.08 / 21.53` |
| Generation Speed (tok/s) (min / med / mean / max) | `13.64 / 14.89 / 14.78 / 15.29` |
| Peak RSS Memory (GB) | **`4.089 GB`** |
