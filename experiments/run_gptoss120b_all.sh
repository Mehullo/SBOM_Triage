#!/usr/bin/env bash
set -euo pipefail

# Combined stripped-down openai/gpt-oss-120b runner (port 8004, max-num-seqs=8):
#   1) Top-15 GraphRAG checklist generation (4 concurrent requests)
#   2) Position-swapped LLM-as-a-Judge: Llama-3.2-3B vs Qwen3.8-27B-FP8
#   3) Position-swapped LLM-as-a-Judge: Llama-3.2-3B vs Qwen3.5-9B-Q4_K_M
# Stops only my own PID on exit — never touches any other GPU process.

MIN_FREE_MIB=67584  # ~66 GB free required for 61 GB gpt-oss-120b + KV cache
PORT=8004

FREE_MIB="$(python -c "import re, subprocess; out=subprocess.check_output(['nvidia-smi'], text=True); m=re.findall(r'^\|\s*\d+\s+\d+\s+\d+\s+\d+\s*\|\s*(\d+)\s*MiB\s*/\s*(\d+)\s*MiB', out, re.M); print(int(m[0][1])-int(m[0][0]) if m else '')" || true)"
if [ -z "${FREE_MIB}" ]; then
  echo "[STOP] Could not parse free VRAM from nvidia-smi. Refusing to launch."
  exit 1
fi
echo "[CHECK] Free VRAM on MIG slice: ${FREE_MIB} MiB (need >= ${MIN_FREE_MIB} MiB)"
if [ "${FREE_MIB}" -lt "${MIN_FREE_MIB}" ]; then
  echo "[STOP] Not enough free VRAM for openai/gpt-oss-120b (61 GB weights)."
  exit 2
fi

mkdir -p logs .cache/vllm .cache/xdg outputs
PARENT_DIR="$(cd .. && pwd)"
SBOM_DIR="$(pwd)"
export HF_HOME="${PARENT_DIR}/.cache/huggingface"
export VLLM_CACHE_ROOT="${SBOM_DIR}/.cache/vllm"
export XDG_CACHE_HOME="${SBOM_DIR}/.cache/xdg"
export HF_HUB_OFFLINE=1

VLLM_PID=""
cleanup_our_vllm() {
  if [ -n "${VLLM_PID}" ] && [[ "${VLLM_PID}" =~ ^[0-9]+$ ]]; then
    echo "[CLEANUP] Stopping ONLY our gpt-oss-120b PID=${VLLM_PID} ..."
    kill -TERM "${VLLM_PID}" 2>/dev/null || true
    sleep 3
    if kill -0 "${VLLM_PID}" 2>/dev/null; then
      kill -KILL "${VLLM_PID}" 2>/dev/null || true
    fi
    echo "[CLEANUP] Our gpt-oss-120b PID=${VLLM_PID} stopped."
  fi
  echo "=== POST-RUN NVIDIA-SMI ==="
  nvidia-smi | grep -E 'MiB /|python' || true
}
trap cleanup_our_vllm EXIT

nohup "${PARENT_DIR}/.venv/bin/vllm" serve openai/gpt-oss-120b \
  --host 127.0.0.1 \
  --port "${PORT}" \
  --max-model-len 4096 \
  --max-num-seqs 8 \
  --gpu-memory-utilization 0.78 \
  --enforce-eager \
  --enable-prefix-caching \
  > logs/vllm_gptoss120b_all.log 2>&1 < /dev/null &

VLLM_PID=$!
echo "${VLLM_PID}" > logs/vllm_gptoss_all.pid
echo "[INFO] Launched our gpt-oss-120b PID=${VLLM_PID} on port ${PORT} (max-num-seqs=8)"

READY=0
for i in $(seq 1 200); do
  if ! kill -0 "${VLLM_PID}" 2>/dev/null; then
    echo "[ERROR] Our vLLM PID=${VLLM_PID} exited early!"
    tail -n 45 logs/vllm_gptoss120b_all.log
    exit 1
  fi
  if curl -s -m 2 "http://127.0.0.1:${PORT}/v1/models" | grep -q 'gpt-oss-120b'; then
    echo "[READY] gpt-oss-120b healthy on port ${PORT} after $((i*3))s!"
    READY=1
    break
  fi
  sleep 3
done
if [ "${READY}" -ne 1 ]; then
  echo "[TIMEOUT] gpt-oss-120b did not become ready within 600s"
  tail -n 35 logs/vllm_gptoss120b_all.log
  exit 1
fi

echo "=== STEP A: gpt-oss-120b TOP-15 GRAPHRAG (CONCURRENT=4) ==="
python - <<'PY'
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

prioritized = json.loads((repo / "outputs/prioritized_risks.json").read_text(encoding="utf-8"))
top15 = prioritized["top_15_risks"][:15]
asset_map = m03.load_asset_profiles(repo / "data/asset_profiles.json")
alias_map = eh.build_asset_alias_map(repo / "data/asset_profiles.json")
schema = RemediationChecklist.model_json_schema()

def run_one(gt):
    ctx = m03.serialize_2hop_subgraph(gt, asset_map, max_paths=3)
    payload = {
        "model": "openai/gpt-oss-120b",
        "messages": [
            {"role": "system", "content": m03.resolve_fix_routing(gt)[1]},
            {"role": "user", "content": ctx},
        ],
        "temperature": 0.0,
        "seed": 42,
        "max_tokens": 512,
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "RemediationChecklist", "schema": schema},
        },
    }
    t0 = time.perf_counter()
    resp = requests.post("http://127.0.0.1:8004/v1/chat/completions", json=payload, timeout=180)
    lat = time.perf_counter() - t0
    resp.raise_for_status()
    data = resp.json()
    raw_out = (data["choices"][0]["message"].get("content") or "").strip()
    usage = data.get("usage") or {}
    chk_obj = None
    sv = False
    err = None
    try:
        chk_obj = RemediationChecklist.model_validate_json(raw_out)
        sv = True
    except ValidationError as exc:
        err = str(exc)
    chk_dict = chk_obj.model_dump() if chk_obj is not None else None
    ov = eh.detect_online_command_violations(chk_obj, raw_out)
    cve_ok = pkg_ok = fix_ok = assets_ok = False
    if chk_dict is not None:
        cve_ok = chk_dict["cve_id"] == gt["cve_id"]
        pkg_ok = chk_dict["package"] == gt["package"]
        fix_ok = eh.normalize_version(chk_dict["fixed_version"]) == eh.normalize_version(gt["fixed_version"])
        assets_ok = set(eh.canonicalise_asset(a, alias_map) for a in chk_dict["affected_assets"]) == set(
            eh.canonicalise_asset(a, alias_map) for a in gt["affected_assets"]
        )
    ex = sv and cve_ok and pkg_ok and fix_ok and assets_ok
    pa = eh.audit_prose_consistency(chk_dict, gt)
    vo = eh.check_fix_version_order(chk_dict["installed_version"] if chk_dict else "", chk_dict["fixed_version"] if chk_dict else "")
    return {
        "rank": gt["rank"], "model_id": "openai/gpt-oss-120b",
        "cve_id_expected": gt["cve_id"], "package_expected": gt["package"],
        "installed_version_expected": gt["installed_version"], "fixed_version_expected": gt["fixed_version"],
        "affected_assets_expected": gt["affected_assets"],
        "schema_valid": sv, "schema_error": err, "exact_pass": ex,
        "online_command_violations": ov, "prose_audit": pa, "version_order_check": vo,
        "latency_seconds": round(lat, 4), "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "checklist": chk_dict, "raw_output": raw_out, "context_block": ctx,
    }

t_wall = time.perf_counter()
with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
    records = sorted(pool.map(run_one, top15), key=lambda r: r["rank"])
wall_s = round(time.perf_counter() - t_wall, 2)

out_path = repo / "outputs/checklists_gptoss120b_graphrag.jsonl"
with out_path.open("w", encoding="utf-8") as fh:
    for r in records:
        fh.write(json.dumps(r) + "\n")
        print(f"[gpt-oss #{r['rank']:02d}] {r['cve_id_expected']} ({r['package_expected']}) | exact={r['exact_pass']} | prose_clean={r['prose_audit']['clean']} ({r['prose_audit']['flags']}) | lat={r['latency_seconds']:.2f}s")

lats = sorted(r["latency_seconds"] for r in records)
n = len(lats)
prose_flags = {}
downgrades = []
for r in records:
    for fl in r["prose_audit"]["flags"]:
        prose_flags[fl] = prose_flags.get(fl, 0) + 1
    if r["version_order_check"]["is_downgrade"]:
        downgrades.append({"rank": r["rank"], "cve_id": r["cve_id_expected"], "package": r["package_expected"], "installed": r["checklist"]["installed_version"], "fixed": r["checklist"]["fixed_version"]})

summary = {
    "model_id": "openai/gpt-oss-120b",
    "mode": "graphrag",
    "concurrent_workers": 4,
    "wall_seconds": wall_s,
    "count": n,
    "schema_valid_count": sum(int(r["schema_valid"]) for r in records),
    "exact_pass_count": sum(int(r["exact_pass"]) for r in records),
    "online_command_violation_count": sum(int(bool(r["online_command_violations"])) for r in records),
    "prose_clean_count": sum(int(r["prose_audit"]["clean"]) for r in records),
    "prose_flags": prose_flags,
    "downgrade_flags": downgrades,
    "mean_latency_seconds": round(sum(lats) / n, 3),
    "p50_latency_seconds": round(lats[n // 2], 3),
    "p95_latency_seconds": round(lats[min(n - 1, int(0.95 * (n - 1)))], 3),
}
(repo / "outputs/gptoss120b_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print("=== GPT-OSS-120B SUMMARY ===")
print(json.dumps(summary, indent=2))
PY

echo "=== STEP B: JUDGE — Llama-3.2-3B vs Qwen3.8-27B-FP8 ==="
python src/05_llm_judge_gptoss.py \
  --base-url "http://127.0.0.1:${PORT}/v1" \
  --model1 outputs/checklists_graphrag_llama32_3b.jsonl \
  --model1-label "Llama-3.2-3B-Instruct" \
  --model2 outputs/checklists_qwen38_27b_graphrag.jsonl \
  --model2-label "Qwen3.8-27B-FP8" \
  --output outputs/judge_gptoss120b_pairwise.jsonl \
  --summary-output outputs/judge_gptoss120b_summary.json \
  --human-sheet outputs/judge_human_check_5alerts.md \
  --limit 15

echo "=== STEP C: JUDGE — Llama-3.2-3B vs Qwen3.5-9B-Q4_K_M ==="
python src/05_llm_judge_gptoss.py \
  --base-url "http://127.0.0.1:${PORT}/v1" \
  --model1 outputs/checklists_graphrag_llama32_3b.jsonl \
  --model1-label "Llama-3.2-3B-Instruct" \
  --model2 outputs/checklists_qwen35_9b_graphrag.jsonl \
  --model2-label "Qwen3.5-9B-Q4_K_M" \
  --output outputs/judge_gptoss120b_llama_vs_qwen9b.jsonl \
  --summary-output outputs/judge_gptoss120b_llama_vs_qwen9b_summary.json \
  --human-sheet outputs/judge_human_check_llama_vs_qwen9b.md \
  --limit 15

echo "=== STEP D: JUDGE — Qwen3.5-9B-Q4_K_M vs gpt-oss-120b ==="
python src/05_llm_judge_gptoss.py \
  --base-url "http://127.0.0.1:${PORT}/v1" \
  --model1 outputs/checklists_qwen35_9b_graphrag.jsonl \
  --model1-label "Qwen3.5-9B-Q4_K_M" \
  --model2 outputs/checklists_gptoss120b_graphrag.jsonl \
  --model2-label "gpt-oss-120b" \
  --output outputs/judge_gptoss120b_qwen9b_vs_gptoss.jsonl \
  --summary-output outputs/judge_gptoss120b_qwen9b_vs_gptoss_summary.json \
  --human-sheet outputs/judge_human_check_qwen9b_vs_gptoss.md \
  --limit 15
