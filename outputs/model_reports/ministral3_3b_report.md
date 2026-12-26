# Quality & Runtime Report — Ministral-3-3B-Instruct-2512-Q4_K_M

- **Model Key:** `ministral3_3b` | **CPU Threads:** `16` (`NUMA node 0`, `n_gpu_layers=0`, `0 MiB` VRAM)
- **Alerts Processed:** `15` | **Wall-Clock Runtime:** **`265.01s`** (4.42 min)
- **Output File:** `outputs/checklists_graphrag_ministral3_3b.jsonl`

## Quality & Safety Metrics
| Metric | Result |
| :--- | :--- |
| Pydantic v2 Schema Validity | **15/15 (100.0%)** |
| Finish Reasons | `{'stop': 15}` |
| Exact Grounding (`cve`, `pkg`, `inst`, `fix`, `assets`) | `15/15`, `15/15`, `15/15`, `13/15`, `15/15` |
| Fix-Available Named in Steps | `6/8` |
| `NO_FIX_AVAILABLE` Honest Wording | `0/7` (`1` contradictions: ['Rank #1 (musl)']) |
| Online-Command Violations | **`0/15`** |
| Air-Gap Cues (staging / checksum / VLAN-FW) | `15/15` / `15/15` / `15/15` |
| Speculative Exploit Claims | `12/15` rows `{'remote code execution': 12}` |
| GBNF Grammar Leaks | `0/15` rows (`0` total tokens) |
| British English Slips (US spelling) | `1` `{'unauthorized': 1}` |
| Boilerplate Jaccard (impact / steps / mitig) | `0.33` / `0.242` / `0.275` |

## Runtime & Memory Metrics
| Metric | Value |
| :--- | :--- |
| Context Tokens (min / med / max) | `276 / 370 / 506` |
| Completion Tokens (min / med / max) | `220 / 271 / 312` |
| TTFT (s) (min / p50 / mean / max) | `1.9 / 2.14 / 2.44 / 6.65` |
| Total Latency (s) (p50 / mean / p95 / max) | `16.65 / 17.31 / 19.47 / 21.96` |
| Generation Speed (tok/s) (min / med / mean / max) | `16.79 / 18.19 / 18.12 / 19.59` |
| Peak RSS Memory (GB) | **`3.895 GB`** |
