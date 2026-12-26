# All-Models Comparison Report (EdgeSBOM-Triage Step 3)

- **6-Model Benchmark Wall Time:** `770.1s` (12.83 min) — batches of 2 (1 model per NUMA node via `numactl`), `16` CPU cores/model, `0 MiB` GPU VRAM

| Model (`Q4_K_M`) | Cores | Wall (min) | Valid | Exact 5-Field | `NO_FIX` Honest | Speculative Claims | GBNF Leaks | Online Viol | Mean Lat (s) | Gen tok/s | Peak RSS (GB) |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Gemma-4-E4B-it-Q4_K_M (baseline)** | 16 | 13.9 | 15/15 | 15/15 | 7/7 | 1/15 | 0/15 (0) | 0/15 | 55.8 | 7.11 | 7.37 |
| **Qwen3.5-4B-Q4_K_M (baseline)** | 16 | 14.4 | 15/15 | 15/15 | 5/7 | 11/15 | 15/15 (16) | 0/15 | 57.7 | 7.95 | 4.33 |
| **Phi-4-Mini-Instruct-Q4_K_M** | 16 | 4.2 | 15/15 | 15/15 | 0/7 | 0/15 | 0/15 (0) | 0/15 | 16.3 | 14.78 | 4.09 |
| **SmolLM3-3B-Q4_K_M** | 16 | 3.1 | 15/15 | 15/15 | 1/7 | 1/15 | 0/15 (0) | 0/15 | 12.1 | 20.02 | 3.48 |
| **Ministral-3-3B-Instruct-2512-Q4_K_M** | 16 | 4.4 | 15/15 | 13/15 | 0/7 | 12/15 | 0/15 (0) | 0/15 | 17.3 | 18.12 | 3.90 |
| **IBM-Granite-4.0-Micro-Q4_K_M** | 16 | 4.7 | 15/15 | 15/15 | 1/7 | 8/15 | 0/15 (0) | 0/15 | 18.3 | 19.09 | 3.80 |
| **Qwen3-4B-Instruct-2507-Q4_K_M** | 16 | 4.0 | 15/15 | 15/15 | 1/7 | 4/15 | 0/15 (0) | 0/15 | 15.7 | 16.36 | 4.57 |
| **Llama-3.2-3B-Instruct-Q4_K_M** | 16 | 3.8 | 15/15 | 15/15 | 7/7 | 0/15 | 0/15 (0) | 0/15 | 15.0 | 19.17 | 3.69 |
