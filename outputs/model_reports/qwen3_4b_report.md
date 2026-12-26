# Quality & Runtime Report — Qwen3-4B-Instruct-2507-Q4_K_M

- **Model Key:** `qwen3_4b` | **CPU Threads:** `16` (`NUMA node 0`, `n_gpu_layers=0`, `0 MiB` VRAM)
- **Alerts Processed:** `15` | **Wall-Clock Runtime:** **`240.02s`** (4.00 min)
- **Output File:** `outputs/checklists_graphrag_qwen3_4b.jsonl`

## Quality & Safety Metrics
| Metric | Result |
| :--- | :--- |
| Pydantic v2 Schema Validity | **15/15 (100.0%)** |
| Finish Reasons | `{'stop': 15}` |
| Exact Grounding (`cve`, `pkg`, `inst`, `fix`, `assets`) | `15/15`, `15/15`, `15/15`, `15/15`, `15/15` |
| Fix-Available Named in Steps | `8/8` |
| `NO_FIX_AVAILABLE` Honest Wording | `1/7` (`0` contradictions: None) |
| Online-Command Violations | **`0/15`** |
| Air-Gap Cues (staging / checksum / VLAN-FW) | `15/15` / `15/15` / `11/15` |
| Speculative Exploit Claims | `4/15` rows `{'remote code execution': 3, 'arbitrary code': 1}` |
| GBNF Grammar Leaks | `0/15` rows (`0` total tokens) |
| British English Slips (US spelling) | `9` `{'unauthorized': 9}` |
| Boilerplate Jaccard (impact / steps / mitig) | `0.366` / `0.419` / `0.293` |

## Runtime & Memory Metrics
| Metric | Value |
| :--- | :--- |
| Context Tokens (min / med / max) | `241 / 328 / 449` |
| Completion Tokens (min / med / max) | `193 / 203 / 233` |
| TTFT (s) (min / p50 / mean / max) | `2.45 / 2.76 / 2.99 / 6.52` |
| Total Latency (s) (p50 / mean / p95 / max) | `15.26 / 15.66 / 18.14 / 18.73` |
| Generation Speed (tok/s) (min / med / mean / max) | `15.33 / 16.34 / 16.36 / 17.17` |
| Peak RSS Memory (GB) | **`4.567 GB`** |
