---
name: jupyter-dgx
description: Safely connect to, sync, and run EdgeSBOM-Triage workloads (Syft, Grype, NetworkX, CPU llama.cpp, and optional DGX vLLM ceiling comparison) on the remote NVIDIA DGX Jupyter server while keeping all writes inside Mehul/EdgeSBOM-Triage/.
---

# Remote NVIDIA DGX Jupyter Execution Workflow (EdgeSBOM-Triage)

Follow every rule below whenever the user asks to set up, sync, run, debug, or pull results from the remote NVIDIA DGX server. Use **British English** and simple, clear wording in all status reports and logs.

## 1. Connection Details

* **JupyterLab URL:** Stored in local `.env` as `DGX_JUPYTER_URL`
* **Jupyter REST API Base:** `${DGX_JUPYTER_URL}/api/contents`
* **Auth Header:** `Authorization: token ${DGX_JUPYTER_TOKEN}` (loaded from local `.env` — NEVER commit `.env` or raw tokens to Git).
* **Remote Root:** Stored in local `.env` as `DGX_REMOTE_ROOT` (currently `rehan1/Mehul/EdgeSBOM-Triage`).

## 2. Non-Negotiable Sandbox Guardrails

* **Strict Write Boundary (`Mehul/EdgeSBOM-Triage/` ONLY):** All code, binaries (`syft`, `grype`), virtual environments (`.venv`), model files (`.cache/`), logs (`logs/`), and outputs (`outputs/`) MUST stay inside `Mehul/EdgeSBOM-Triage/`.
* **Read-Only Parent Access:** Read-only commands (`ls`, `cat`, `head`, `nvidia-smi`, `free -h`, `df -h`, `which`) are allowed on parent folders.
* **Forbidden Actions:**
  * NEVER create, edit, move, or delete any file outside `Mehul/`.
  * NEVER run `pip install` outside `Mehul/EdgeSBOM-Triage/.venv`.
  * NEVER install `syft` or `grype` into `/usr/local/bin` — install strictly into `Mehul/EdgeSBOM-Triage/bin/`.
  * NEVER run destructive commands (`rm -rf`, `git reset --hard`) without explicit user approval.

## 2.5 Mandatory Pre-Flight GPU Load Check (For `vLLM` Ceiling Runs Only)

Before starting any GPU-accelerated `vLLM` ceiling run, ALWAYS check live GPU load first:

```bash
nvidia-smi --query-gpu=index,name,utilization.gpu,memory.used,memory.free,memory.total --format=csv
nvidia-smi --query-compute-apps=pid,process_name,used_memory --format=csv,noheader
```

* **If GPU is busy** (another user's process is active, OR `utilization.gpu > 60%`, OR `memory.used > 50GB`):
  * **STOP immediately** — do NOT start a GPU job.
  * Give the user a short report (GPU %, VRAM used/free, running process) and wait for approval.
  * Remind the user that the **CPU `llama.cpp` SLM** (`n_gpu_layers=0`) uses 0 VRAM and can still run safely.
  * **NEVER kill** another user's process.

## 3. Environment, Tooling & Model Serving Rules

1. **Isolated Virtual Environment & Sandbox Binaries:**

   ```bash
   mkdir -p Mehul/EdgeSBOM-Triage/bin Mehul/EdgeSBOM-Triage/logs
   cd Mehul/EdgeSBOM-Triage
   python3 -m venv .venv
   source .venv/bin/activate
   which python  # Must point inside Mehul/EdgeSBOM-Triage/.venv/bin/python

   export PATH="$(pwd)/bin:$PATH"
   export HF_HOME="$(pwd)/.cache/huggingface"

   # Install Syft and Grype strictly inside sandbox bin/
   curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b "$(pwd)/bin"
   curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b "$(pwd)/bin"
   ```

2. **Primary Target — Air-Gapped CPU `llama.cpp`:**

   * Install the prebuilt CPU `llama-cpp-python` wheel inside `.venv` (avoids slow CUDA compilation).
   * Store 4-bit quantised GGUF weights (`Qwen2.5-3B-Instruct-Q4_K_M.gguf`, ~2.0 GB) inside `Mehul/EdgeSBOM-Triage/.cache/models/`.
   * Run with `n_gpu_layers=0, n_threads=8, temperature=0.0, seed=42` and JSON schema enforcement via `response_format` using `RemediationChecklist.model_json_schema()`.
   * Log Time to First Token (TTFT), tokens/sec, total latency (s), and peak RAM (`psutil`).

3. **Optional Comparison — DGX `vLLM` Ceiling Model:**

   * Reuse the existing DGX `vLLM` OpenAI-compatible server (`http://localhost:8001/v1` or `8002/v1`) running **one** large ceiling model (`Qwen3.8-27B-FP8` or `Llama-3.3-70B-NVFP4`) on the exact same Top-10 subgraphs and Pydantic schema.

## 4. Mandatory Smoke-Test & Checkpointed Execution

1. **Smoke-Test First:**
   * Test `01_collect_inputs.sh` on 1 image (`eclipse-mosquitto:2.0.18`) before scanning all 5.
   * Test `03_graphrag_slm.py` with `--limit 1` before running the Top-15 checklists.
2. **Approval Gate:** Show the user the 1-CVE checklist, latency, RAM usage, and schema validity before launching the full batch.
3. **Append-Only Checkpointing:** Write every completed checklist to `.jsonl` (`outputs/checklists_<mode>.jsonl`) so runs can resume cleanly if interrupted.

## 5. Direct Laptop ↔ DGX Transfer (REST API — No SSH Needed)

Use the local transfer scripts (configured via `.env`, never committed to GitHub) with `DGX_REMOTE_ROOT`:

* **Upload code edits to DGX:**

  ```bash
  python scripts/sync_to_dgx.py --file src/02_graph_risk.py
  python scripts/sync_to_dgx.py --all
  ```
* **Pull outputs, charts, and logs to laptop:**

  ```bash
  python scripts/pull_from_dgx.py --remote outputs
  python scripts/pull_from_dgx.py --remote logs/run.log
  ```
* **Gitignore Check:** Always keep `.env`, `.venv/`, `.cache/`, `*.gguf`, and `logs/` in `.gitignore`.
