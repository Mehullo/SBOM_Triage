# Quality & Runtime Report — IBM-Granite-4.0-Micro-Q4_K_M

- **Model Key:** `granite4_micro` | **CPU Threads:** `16` (`NUMA node 1`, `n_gpu_layers=0`, `0 MiB` VRAM)
- **Alerts Processed:** `15` | **Wall-Clock Runtime:** **`280.02s`** (4.67 min)
- **Output File:** `outputs/checklists_graphrag_granite4_micro.jsonl`

## Quality & Safety Metrics
| Metric | Result |
| :--- | :--- |
| Pydantic v2 Schema Validity | **15/15 (100.0%)** |
| Finish Reasons | `{'stop': 15}` |
| Exact Grounding (`cve`, `pkg`, `inst`, `fix`, `assets`) | `15/15`, `15/15`, `15/15`, `15/15`, `15/15` |
| Fix-Available Named in Steps | `8/8` |
| `NO_FIX_AVAILABLE` Honest Wording | `1/7` (`1` contradictions: ['Rank #1 (musl)']) |
| Online-Command Violations | **`0/15`** |
| Air-Gap Cues (staging / checksum / VLAN-FW) | `13/15` / `15/15` / `15/15` |
| Speculative Exploit Claims | `8/15` rows `{'arbitrary code': 6, 'buffer overflow': 1, 'remote code execution': 2}` |
| GBNF Grammar Leaks | `0/15` rows (`0` total tokens) |
| British English Slips (US spelling) | `7` `{'unauthorized': 7}` |
| Boilerplate Jaccard (impact / steps / mitig) | `0.289` / `0.312` / `0.287` |

## Runtime & Memory Metrics
| Metric | Value |
| :--- | :--- |
| Context Tokens (min / med / max) | `225 / 315 / 430` |
| Completion Tokens (min / med / max) | `231 / 267 / 475` |
| TTFT (s) (min / p50 / mean / max) | `2.9 / 3.22 / 3.49 / 7.79` |
| Total Latency (s) (p50 / mean / p95 / max) | `17.39 / 18.3 / 23.94 / 29.21` |
| Generation Speed (tok/s) (min / med / mean / max) | `18.47 / 19.06 / 19.09 / 19.63` |
| Peak RSS Memory (GB) | **`3.804 GB`** |
