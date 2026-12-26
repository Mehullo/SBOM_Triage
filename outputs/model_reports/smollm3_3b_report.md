# Quality & Runtime Report — SmolLM3-3B-Q4_K_M

- **Model Key:** `smollm3_3b` | **CPU Threads:** `16` (`NUMA node 1`, `n_gpu_layers=0`, `0 MiB` VRAM)
- **Alerts Processed:** `15` | **Wall-Clock Runtime:** **`185.01s`** (3.08 min)
- **Output File:** `outputs/checklists_graphrag_smollm3_3b.jsonl`

## Quality & Safety Metrics
| Metric | Result |
| :--- | :--- |
| Pydantic v2 Schema Validity | **15/15 (100.0%)** |
| Finish Reasons | `{'stop': 15}` |
| Exact Grounding (`cve`, `pkg`, `inst`, `fix`, `assets`) | `15/15`, `15/15`, `15/15`, `15/15`, `15/15` |
| Fix-Available Named in Steps | `8/8` |
| `NO_FIX_AVAILABLE` Honest Wording | `1/7` (`0` contradictions: None) |
| Online-Command Violations | **`0/15`** |
| Air-Gap Cues (staging / checksum / VLAN-FW) | `15/15` / `15/15` / `14/15` |
| Speculative Exploit Claims | `1/15` rows `{'arbitrary code': 1}` |
| GBNF Grammar Leaks | `0/15` rows (`0` total tokens) |
| British English Slips (US spelling) | `4` `{'unauthorized': 4}` |
| Boilerplate Jaccard (impact / steps / mitig) | `0.34` / `0.688` / `0.808` |

## Runtime & Memory Metrics
| Metric | Value |
| :--- | :--- |
| Context Tokens (min / med / max) | `225 / 315 / 430` |
| Completion Tokens (min / med / max) | `178 / 199 / 229` |
| TTFT (s) (min / p50 / mean / max) | `1.63 / 1.92 / 2.03 / 4.63` |
| Total Latency (s) (p50 / mean / p95 / max) | `11.95 / 12.11 / 13.72 / 15.43` |
| Generation Speed (tok/s) (min / med / mean / max) | `19.6 / 19.94 / 20.02 / 20.65` |
| Peak RSS Memory (GB) | **`3.485 GB`** |
