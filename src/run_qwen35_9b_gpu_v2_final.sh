#!/usr/bin/env bash
set -euo pipefail

# Runs Qwen/Qwen3.5-9B on the DGX B200 GPU via vLLM (strictly storing cache
# inside Mehul/EdgeSBOM-Triage/.cache/) against the exact v2_final pipeline,
# writes outputs/checklists_qwen35_9b_gpu_v2_final.jsonl and
# outputs/qwen35_9b_gpu_v2_final_summary.json, and cleanly stops ONLY its own
# vLLM PID on exit.

mkdir -p logs .cache/huggingface .cache/vllm .cache/xdg outputs
PARENT_DIR="$(cd .. && pwd)"
SBOM_DIR="$(pwd)"
export HF_HOME="${SBOM_DIR}/.cache/huggingface"
export VLLM_CACHE_ROOT="${SBOM_DIR}/.cache/vllm"
export XDG_CACHE_HOME="${SBOM_DIR}/.cache/xdg"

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

echo "[INFO] Starting vLLM server for Qwen/Qwen3.5-9B on 127.0.0.1:8008 ..."
nohup "${PARENT_DIR}/.venv/bin/vllm" serve Qwen/Qwen3.5-9B \
  --host 127.0.0.1 --port 8008 --max-model-len 4096 --max-num-seqs 16 \
  --gpu-memory-utilization 0.45 --language-model-only --enable-prefix-caching \
  --enforce-eager --disable-flashinfer-autotune \
  --default-chat-template-kwargs '{"enable_thinking": false}' \
  > logs/vllm_qwen35_9b_v2_final.log 2>&1 < /dev/null &
ACTIVE_PID=$!
echo "[INFO] vLLM PID=${ACTIVE_PID}"

READY=0
for i in $(seq 1 300); do
  if ! kill -0 "${ACTIVE_PID}" 2>/dev/null; then
    echo "[ERROR] vLLM process exited early! Last 40 log lines:" >&2
    tail -n 40 logs/vllm_qwen35_9b_v2_final.log >&2
    exit 1
  fi
  if curl -s -m 2 http://127.0.0.1:8008/v1/models | grep -q 'Qwen3.5-9B'; then
    echo "[READY] Qwen/Qwen3.5-9B ready after $((i*2))s"
    READY=1
    break
  fi
  sleep 2
done

if [ "${READY}" -ne 1 ]; then
  echo "[ERROR] Timed out waiting for vLLM server. Last 40 log lines:" >&2
  tail -n 40 logs/vllm_qwen35_9b_v2_final.log >&2
  exit 1
fi

python -u - <<'PY'
import concurrent.futures, importlib.util, json, sys, time
from pathlib import Path
import requests
from pydantic import ValidationError

repo = Path(".").resolve()
sys.path.insert(0, str(repo))
from src.schemas import RemediationChecklist

def load_mod(name, rel):
    spec = importlib.util.spec_from_file_location(name, repo / rel)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m

m03 = load_mod("m03", "src/03_graphrag_slm.py")
eh = load_mod("eh", "src/04_eval_harness.py")

risks = m03.load_top_risks(repo / "outputs/prioritized_risks.json", limit=15)
asset_map = m03.load_asset_profiles(repo / "data/asset_profiles.json")
alias_map = eh.build_asset_alias_map(repo / "data/asset_profiles.json")
schema = RemediationChecklist.model_json_schema()

def run_one(r):
    ctx = m03.serialize_2hop_subgraph(r, asset_map, max_paths=3)
    sys_p = m03.get_system_prompt(r) if hasattr(m03, "get_system_prompt") else m03.SYSTEM_PROMPT
    payload = {
        "model": "Qwen/Qwen3.5-9B",
        "messages": [{"role": "system", "content": sys_p}, {"role": "user", "content": ctx}],
        "temperature": 0.0,
        "seed": 42,
        "max_tokens": 512,
        "response_format": {"type": "json_schema", "json_schema": {"name": "RemediationChecklist", "schema": schema}},
        "chat_template_kwargs": {"enable_thinking": False},
    }
    t0 = time.perf_counter()
    resp = requests.post("http://127.0.0.1:8008/v1/chat/completions", json=payload, timeout=180)
    lat = round(time.perf_counter() - t0, 4)
    resp.raise_for_status()
    raw = (resp.json()["choices"][0]["message"].get("content") or "").strip()
    chk = None
    sv = False
    try:
        chk = RemediationChecklist.model_validate_json(raw).model_dump()
        sv = True
    except ValidationError:
        pass
    return {
        "rank": r["rank"],
        "cve_id_expected": r["cve_id"],
        "package_expected": r["package"],
        "installed_version_expected": r["installed_version"],
        "fixed_version_expected": r["fixed_version"],
        "affected_assets_expected": r["affected_assets"],
        "schema_valid": sv,
        "checklist": chk,
        "raw_output": raw,
        "context_block": ctx,
        "latency_seconds": lat,
        "model_id": "Qwen/Qwen3.5-9B (vLLM, DGX B200 GPU)",
    }

t_wall0 = time.perf_counter()
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    rows = sorted(pool.map(run_one, risks), key=lambda x: x["rank"])
wall = round(time.perf_counter() - t_wall0, 2)

out_path = repo / "outputs/checklists_qwen35_9b_gpu_v2_final.jsonl"
with out_path.open("w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")

metrics = eh.evaluate_record_set(
    records=rows,
    risks=risks,
    mode="improved",
    alias_map=alias_map,
)
gates = metrics["operator_ready_gate_pass_counts"]
lats = sorted(r["latency_seconds"] for r in rows)
n = len(rows)
summary = {
    "model": "Qwen3.5-9B (GPU, v2_final)",
    "model_id": "Qwen/Qwen3.5-9B (vLLM, DGX B200 GPU)",
    "pipeline": "v2_final",
    "count": metrics["count"],
    "schema_valid": metrics["schema_valid_count"],
    "grounded_pass": gates["exact_field_grounding"],
    "prose_clean": gates["zero_prose_flags"],
    "prose_flags": metrics["prose_audit_summary"]["flag_counts"],
    "online_viol": metrics["count"] - gates["zero_online_commands"],
    "downgrades_clean": gates["zero_downgrades"],
    "unique_mit_pct": metrics["unique_mitigations_pct"],
    "sys_orr_count": metrics["operator_ready_count"],
    "sys_orr_pct": metrics["operator_ready_rate_pct"],
    "model_only_orr_count": metrics["model_only_operator_ready_count"],
    "model_only_orr_pct": metrics["model_only_operator_ready_rate_pct"],
    "faithfulness": metrics["mean_deterministic_faithfulness"],
    "wall_time_seconds": wall,
    "mean_latency_seconds": round(sum(lats) / n, 3) if n else 0.0,
    "p50_latency_seconds": round(lats[n // 2], 3) if n else 0.0,
    "p95_latency_seconds": round(lats[min(n - 1, int(0.95 * (n - 1)))], 3) if n else 0.0,
}
summary_path = repo / "outputs/qwen35_9b_gpu_v2_final_summary.json"
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print("=== QWEN3.5-9B GPU V2_FINAL SUMMARY ===", flush=True)
print(json.dumps(summary, indent=2), flush=True)
PY
