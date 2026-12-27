#!/usr/bin/env bash
set -euo pipefail

# Fully automated v2 pipeline refresh against updated prioritized_risks.json
# (plc-gateway orphan ratio 0.0095) and hardened 03_graphrag_slm.py (split
# Fix/No-Fix prompts, pre-inference downgrade gate, 1-line CVE summaries).
# Stops only my own vLLM PIDs — never touches any other GPU process.

mkdir -p logs .cache/vllm .cache/xdg outputs
PARENT_DIR="$(cd .. && pwd)"
SBOM_DIR="$(pwd)"
export HF_HOME="${PARENT_DIR}/.cache/huggingface"
export VLLM_CACHE_ROOT="${SBOM_DIR}/.cache/vllm"
export XDG_CACHE_HOME="${SBOM_DIR}/.cache/xdg"
export HF_HUB_OFFLINE=1

ACTIVE_PID=""
cleanup_active() {
  if [ -n "${ACTIVE_PID}" ] && [[ "${ACTIVE_PID}" =~ ^[0-9]+$ ]]; then
    echo "[CLEANUP] Stopping ONLY our vLLM PID=${ACTIVE_PID} ..."
    kill -TERM "${ACTIVE_PID}" 2>/dev/null || true
    sleep 3
    if kill -0 "${ACTIVE_PID}" 2>/dev/null; then
      kill -KILL "${ACTIVE_PID}" 2>/dev/null || true
    fi
    ACTIVE_PID=""
  fi
}
trap cleanup_active EXIT

echo "=== [1/4] CPU SLMs on updated 03_graphrag_slm.py (Llama-3.2-3B & Gemma-4-E4B) ==="
python src/03_graphrag_slm.py --model llama32_3b --n-threads 16 --output outputs/checklists_graphrag_llama32_3b_v2_final.jsonl --model-path .cache/models/Llama-3.2-3B-Instruct-Q4_K_M.gguf || \
python -c "
import importlib.util, json, sys
from pathlib import Path
repo = Path('.').resolve(); sys.path.insert(0, str(repo))
from src.schemas import RemediationChecklist
spec = importlib.util.spec_from_file_location('m03', repo/'src/03_graphrag_slm.py')
m03 = importlib.util.module_from_spec(spec); spec.loader.exec_module(m03)
risks = m03.load_top_risks(repo/'outputs/prioritized_risks.json', limit=15)
asset_map = m03.load_asset_profiles(repo/'data/asset_profiles.json')
schema = RemediationChecklist.model_json_schema()
for key, fname in [('llama32_3b', 'Llama-3.2-3B-Instruct-Q4_K_M.gguf'), ('gemma4', 'gemma-4-E4B-it-Q4_K_M.gguf')]:
    llm, lt = m03.load_llm(repo/'.cache/models'/fname, n_threads=16, n_ctx=2048, seed=42)
    out = repo/f'outputs/checklists_graphrag_{key}_v2_final.jsonl'
    with out.open('w', encoding='utf-8') as fh:
        for r in risks:
            ctx = m03.serialize_2hop_subgraph(r, asset_map, max_paths=3)
            rec = m03.generate_checklist(llm, r, ctx, schema, max_tokens=512)
            rec['model_key'] = key; rec['model_name'] = fname
            fh.write(json.dumps(rec) + '\n'); fh.flush()
    print(f'[OK] {key}: wrote 15 rows to {out.name}')
"

echo "=== [2/4] DGX GPU: Qwen3.8-27B-FP8 (CUDA graphs, max-num-seqs=32) ==="
nohup "${PARENT_DIR}/.venv/bin/vllm" serve Qwen/Qwen3.8-27B-FP8 \
  --host 127.0.0.1 --port 8006 --max-model-len 4096 --max-num-seqs 32 \
  --gpu-memory-utilization 0.85 --language-model-only --enable-prefix-caching \
  --default-chat-template-kwargs '{"enable_thinking": false}' \
  > logs/vllm_qwen27b_v2_final.log 2>&1 < /dev/null &
ACTIVE_PID=$!
for i in $(seq 1 120); do
  if curl -s -m 2 http://127.0.0.1:8006/v1/models | grep -q 'Qwen3.8-27B-FP8'; then
    echo "[READY] Qwen3.8-27B-FP8 after $((i*2))s"
    break
  fi
  sleep 2
done
python - <<'PY'
import concurrent.futures, importlib.util, json, sys, time
from pathlib import Path
import requests
from pydantic import ValidationError

repo = Path(".").resolve(); sys.path.insert(0, str(repo))
from src.schemas import RemediationChecklist
spec = importlib.util.spec_from_file_location("m03", repo/"src/03_graphrag_slm.py")
m03 = importlib.util.module_from_spec(spec); spec.loader.exec_module(m03)
risks = m03.load_top_risks(repo/"outputs/prioritized_risks.json", limit=15)
asset_map = m03.load_asset_profiles(repo/"data/asset_profiles.json")
schema = RemediationChecklist.model_json_schema()

def run_one(r):
    ctx = m03.serialize_2hop_subgraph(r, asset_map, max_paths=3)
    sys_p = m03.get_system_prompt(r) if hasattr(m03, "get_system_prompt") else m03.SYSTEM_PROMPT
    payload = {
        "model": "Qwen/Qwen3.8-27B-FP8",
        "messages": [{"role": "system", "content": sys_p}, {"role": "user", "content": ctx}],
        "temperature": 0.0, "seed": 42, "max_tokens": 512,
        "response_format": {"type": "json_schema", "json_schema": {"name": "RemediationChecklist", "schema": schema}},
        "chat_template_kwargs": {"enable_thinking": False},
    }
    t0 = time.perf_counter()
    resp = requests.post("http://127.0.0.1:8006/v1/chat/completions", json=payload, timeout=180)
    lat = round(time.perf_counter() - t0, 4)
    resp.raise_for_status()
    raw = (resp.json()["choices"][0]["message"].get("content") or "").strip()
    chk = None; sv = False
    try:
        chk = RemediationChecklist.model_validate_json(raw).model_dump(); sv = True
    except ValidationError:
        pass
    return {"rank": r["rank"], "cve_id_expected": r["cve_id"], "package_expected": r["package"],
            "installed_version_expected": r["installed_version"], "fixed_version_expected": r["fixed_version"],
            "affected_assets_expected": r["affected_assets"], "schema_valid": sv, "checklist": chk,
            "raw_output": raw, "context_block": ctx, "latency_seconds": lat}

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    rows = sorted(pool.map(run_one, risks), key=lambda x: x["rank"])
out = repo/"outputs/checklists_qwen38_27b_graphrag_v2_final.jsonl"
with out.open("w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
print("[OK] Qwen3.8-27B-FP8 v2 final:", sum(1 for x in rows if x["schema_valid"]), "/ 15 schema valid")
PY
cleanup_active
sleep 3

echo "=== [3/4] DGX GPU: openai/gpt-oss-120b (max_tokens=2048, concurrent=8) ==="
nohup "${PARENT_DIR}/.venv/bin/vllm" serve openai/gpt-oss-120b \
  --host 127.0.0.1 --port 8007 --max-model-len 4096 --max-num-seqs 16 \
  --gpu-memory-utilization 0.85 --enable-prefix-caching \
  > logs/vllm_gptoss120b_v2_final.log 2>&1 < /dev/null &
ACTIVE_PID=$!
for i in $(seq 1 180); do
  if curl -s -m 2 http://127.0.0.1:8007/v1/models | grep -q 'gpt-oss-120b'; then
    echo "[READY] gpt-oss-120b after $((i*3))s"
    break
  fi
  sleep 3
done
python - <<'PY'
import concurrent.futures, importlib.util, json, sys, time
from pathlib import Path
import requests
from pydantic import ValidationError

repo = Path(".").resolve(); sys.path.insert(0, str(repo))
from src.schemas import RemediationChecklist
spec = importlib.util.spec_from_file_location("m03", repo/"src/03_graphrag_slm.py")
m03 = importlib.util.module_from_spec(spec); spec.loader.exec_module(m03)
risks = m03.load_top_risks(repo/"outputs/prioritized_risks.json", limit=15)
asset_map = m03.load_asset_profiles(repo/"data/asset_profiles.json")
schema = RemediationChecklist.model_json_schema()

def run_one(r):
    ctx = m03.serialize_2hop_subgraph(r, asset_map, max_paths=3)
    sys_p = m03.get_system_prompt(r) if hasattr(m03, "get_system_prompt") else m03.SYSTEM_PROMPT
    payload = {
        "model": "openai/gpt-oss-120b",
        "messages": [{"role": "system", "content": sys_p}, {"role": "user", "content": ctx}],
        "temperature": 0.0, "seed": 42, "max_tokens": 2048,
        "response_format": {"type": "json_schema", "json_schema": {"name": "RemediationChecklist", "schema": schema}},
    }
    t0 = time.perf_counter()
    resp = requests.post("http://127.0.0.1:8007/v1/chat/completions", json=payload, timeout=180)
    lat = round(time.perf_counter() - t0, 4)
    resp.raise_for_status()
    raw = (resp.json()["choices"][0]["message"].get("content") or "").strip()
    chk = None; sv = False
    try:
        chk = RemediationChecklist.model_validate_json(raw).model_dump(); sv = True
    except ValidationError:
        pass
    return {"rank": r["rank"], "cve_id_expected": r["cve_id"], "package_expected": r["package"],
            "installed_version_expected": r["installed_version"], "fixed_version_expected": r["fixed_version"],
            "affected_assets_expected": r["affected_assets"], "schema_valid": sv, "checklist": chk,
            "raw_output": raw, "context_block": ctx, "latency_seconds": lat}

with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    rows = sorted(pool.map(run_one, risks), key=lambda x: x["rank"])
out = repo/"outputs/checklists_gptoss120b_graphrag_v2_final.jsonl"
with out.open("w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
print("[OK] gpt-oss-120b v2 final:", sum(1 for x in rows if x["schema_valid"]), "/ 15 schema valid")
PY
cleanup_active
sleep 3

echo "=== [4/4] Refresh Eval, ORR, & Tests ==="
python src/04_eval_harness.py --skip-llm
python src/compute_orr.py
pytest -v
echo "=== [ALL DONE] FULL V2 PIPELINE COMPLETE ==="
