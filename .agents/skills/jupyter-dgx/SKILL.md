---
name: jupyter-dgx
description: Safely connect to, sync, and execute EdgeSBOM-Triage workloads (Syft, SQLite vuln DB, NetworkX, and llama.cpp GGUF SLMs) on the remote NVIDIA DGX Jupyter server while strictly confining all writes, binaries, virtual environments, and caches inside Mehul/EdgeSBOM-Triage/.
---

# Remote NVIDIA DGX Jupyter Execution Workflow (EdgeSBOM-Triage)

Whenever the user asks to set up, sync, run, debug, or pull results from the remote NVIDIA DGX Jupyter environment, follow every rule and step below.

## 1. Connection Details

* **JupyterLab URL:** Stored in local `.env` as `DGX_JUPYTER_URL` (e.g., `http://172.16.1.90:3124`)
* **Jupyter REST API Base:** `${DGX_JUPYTER_URL}/api/contents`
* **Auth Header:** `Authorization: token ${DGX_JUPYTER_TOKEN}` (loaded from local `.env` — NEVER commit `.env` or raw tokens to Git).
* **Remote Root:** `Mehul/EdgeSBOM-Triage`

## 2. Non-Negotiable Sandbox Guardrails

* **Strict Write Boundary (`Mehul/EdgeSBOM-Triage/` ONLY):** Every file write, binary (`syft`), virtual environment (`Mehul/EdgeSBOM-Triage/.venv`), Hugging Face / GGUF cache (`Mehul/EdgeSBOM-Triage/.cache/`), SQLite DB (`Mehul/EdgeSBOM-Triage/data/vuln_db/`), log file (`Mehul/EdgeSBOM-Triage/logs/`), and output artifact MUST reside strictly inside `Mehul/EdgeSBOM-Triage/`.
* **Read-Only Parent Access:** Read-only terminal commands (`ls`, `cat`, `head`, `nvidia-smi`, `free -h`, `df -h`, `which`) are allowed on parent/shared directories to inspect hardware.
* **Forbidden Actions:**
  * NEVER create, modify, move, or delete any file outside `Mehul/`.
  * NEVER run `pip install` outside `Mehul/EdgeSBOM-Triage/.venv` (no global or `--user` installs).
  * NEVER install `syft` into `/usr/local/bin` — install strictly into `Mehul/EdgeSBOM-Triage/bin/`.
  * NEVER auto-run destructive commands (`rm -rf`, `git reset --hard`) without explicit user confirmation.

## 2.5 Mandatory Pre-Flight GPU Load Check (Shared-Server Guardrail)

Before launching ANY GPU-accelerated `llama.cpp` workload, ALWAYS inspect live GPU utilization and active compute processes first:

```bash
nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.free,memory.total --format=csv
nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv,noheader
```

### Trigger Condition (GPU Under Load)

If any of the following is true:

* Another active compute process is listed by `--query-compute-apps` (not owned by your current run), OR
* `utilization.gpu > 60%`, OR
* `memory.used > 50GB`,

### Required Agent Behavior

* **STOP immediately** — do NOT launch a GPU workload.
* Report the GPU utilization %, VRAM used/free, and active process(es) to the user.
* Wait for explicit approval, or offer to run `llama.cpp` in **simulated SME CPU-only mode** (`n_gpu_layers=0, n_threads=8`), which requires 0 VRAM and directly benchmarks edge-workstation feasibility.
* **NEVER kill** (`kill`, `pkill`) another user's GPU process.

## 3. Environment, Tooling & Offline SLM Setup (DGX)

1. **Isolated Virtual Environment & Local `syft` Binary:**

   ```bash
   mkdir -p Mehul/EdgeSBOM-Triage/bin Mehul/EdgeSBOM-Triage/logs
   cd Mehul/EdgeSBOM-Triage
   python3 -m venv .venv
   source .venv/bin/activate
   which python  # Must point inside Mehul/EdgeSBOM-Triage/.venv/bin/python

   export PATH="$(pwd)/bin:$PATH"
   export HF_HOME="$(pwd)/.cache/huggingface"

   # Install Anchore Syft strictly inside sandbox bin/
   curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b "$(pwd)/bin"
   syft version
   ```

2. **Air-Gapped `llama.cpp` (`llama-cpp-python`) Setup:**

   * Install `llama-cpp-python` with CUDA support inside `.venv` (or CPU-only fallback if CUDA wheel build is slow) so the exact same Python script can benchmark both:
     * **DGX GPU Mode:** `n_gpu_layers=-1` (fast batch generation for Top-15 checklists & ablations).
     * **Simulated SME Edge Workstation Mode:** `n_gpu_layers=0, n_threads=8` (measures realistic air-gapped CPU-only latency for UK SME manufacturers).
   * **Quantised GGUF Models (stored in `Mehul/EdgeSBOM-Triage/.cache/models/`):**
     * Primary: `Qwen2.5-7B-Instruct-Q4_K_M.gguf` (~4.7 GB)
     * Ultra-Light Edge: `Llama-3.2-3B-Instruct-Q4_K_M.gguf` (~2.0 GB)
     * Post-Deadline v2.0: `Phi-3.5-mini-instruct-Q4_K_M.gguf` (~2.4 GB)
   * Always enforce deterministic generation (`temperature=0.0, seed=42`) and grammar-constrained JSON output via `response_format={"type": "json_object", "schema": RemediationChecklist.model_json_schema()}`.

## 4. Mandatory Smoke-Test & Checkpointed Execution Protocol

Before running any full multi-container or multi-model benchmark:

1. **1-Container / 1-CVE Smoke Test First:**
   * Test `01_collect_sboms.sh` on 1 image (`alpine:3.18.4`) to verify `syft registry:` works without Docker daemon.
   * Test `04_graphrag_slm.py` on 1 top CVE (`--limit 1`) to verify Pydantic JSON validity, zero network calls, and latency logging.
2. **Smoke-Test Verification Gate:** Show the 1-CVE output checklist, latency (TTFT + tokens/sec), and schema validity to the user before running the full Top-15 checklists and historical benchmark.
3. **Resilient Checkpointing:** Append every generated checklist and benchmark trial to `.jsonl` (`outputs/checklists_<model>.jsonl`) so interrupted runs resume cleanly. Run long jobs in the background (`nohup ... > logs/run.log 2>&1 &`).

## 5. Direct Laptop ↔ DGX Transfer (REST API — No SSH Needed)

Keep GitHub (`origin/main`) strictly for clean code, small summary metrics (`metrics_summary.json`), charts, and documentation. Transfer raw SBOMs, `.jsonl` logs, and HTML explorers directly between laptop and DGX using the Jupyter Contents REST API (`scripts/sync_to_dgx.py` and `scripts/pull_from_dgx.py`).

* **Remote Root:** `Mehul/EdgeSBOM-Triage` (both scripts must assert all paths stay strictly inside `Mehul/EdgeSBOM-Triage/`).
* **Upload modified code to DGX:**

  ```bash
  python scripts/sync_to_dgx.py --file src/03_graph_risk.py
  python scripts/sync_to_dgx.py --all
  ```
* **Pull outputs, charts, checklists, and logs to laptop:**

  ```bash
  python scripts/pull_from_dgx.py --remote outputs
  python scripts/pull_from_dgx.py --remote logs/run.log
  ```
* **Gitignore Mandate:** Always ensure `.env`, `.venv/`, `.cache/`, `*.gguf`, `data/vuln_db/*.db`, and `logs/` are in `.gitignore`.
