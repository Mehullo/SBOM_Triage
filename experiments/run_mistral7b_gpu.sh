#!/usr/bin/env bash
set -euo pipefail

# Runs mistralai/Mistral-7B-Instruct-v0.3 GraphRAG-only Top-15 via stripped vLLM.
# Reads cached weights read-only from HF_HOME, which must be set first.
# Writes ALL logs, caches, and outputs strictly inside Mehul/EdgeSBOM-Triage/.
# Stops only my own PID on exit — never touches any other GPU process.

mkdir -p logs .cache/vllm .cache/xdg outputs

PARENT_DIR="$(cd .. && pwd)"
SBOM_DIR="$(pwd)"
export HF_HOME="${HF_HOME:?Set HF_HOME to the folder that holds the cached weights}"
export VLLM_CACHE_ROOT="${SBOM_DIR}/.cache/vllm"
export XDG_CACHE_HOME="${SBOM_DIR}/.cache/xdg"
export HF_HUB_OFFLINE=1
export LLM_CONTEXT_LEN="${LLM_CONTEXT_LEN:-2048}"

MODEL_PATH="${HF_HOME}/models--mistralai--Mistral-7B-Instruct-v0.3/snapshots/c170c708c41dac9275d15a8fff4eca08d52bab71"
PORT=8004

python -c "import socket; s=socket.socket(); s.bind(('127.0.0.1', ${PORT})); s.close(); print('PORT ${PORT} FREE')"

VLLM_PID=""
cleanup_our_vllm() {
  if [ -n "${VLLM_PID}" ] && [[ "${VLLM_PID}" =~ ^[0-9]+$ ]]; then
    echo "[CLEANUP] Stopping ONLY our vLLM PID=${VLLM_PID} ..."
    kill -TERM "${VLLM_PID}" 2>/dev/null || true
    sleep 3
    if kill -0 "${VLLM_PID}" 2>/dev/null; then
      kill -KILL "${VLLM_PID}" 2>/dev/null || true
    fi
    echo "[CLEANUP] Our vLLM PID=${VLLM_PID} stopped."
  fi
  echo "=== POST-RUN NVIDIA-SMI ==="
  nvidia-smi | grep -E 'MiB /|python' || true
}
trap cleanup_our_vllm EXIT

echo "=== PRE-RUN VRAM ==="
nvidia-smi | grep -E 'MiB /|python' || true

nohup "${PARENT_DIR}/.venv/bin/vllm" serve "${MODEL_PATH}" \
  --served-model-name mistralai/Mistral-7B-Instruct-v0.3 \
  --host 127.0.0.1 \
  --port "${PORT}" \
  --max-model-len "${LLM_CONTEXT_LEN}" \
  --max-num-seqs 1 \
  --gpu-memory-utilization 0.22 \
  --enforce-eager \
  --enable-prefix-caching \
  --tokenizer-mode mistral \
  --config-format mistral \
  --load-format mistral \
  > logs/vllm_mistral7b.log 2>&1 < /dev/null &

VLLM_PID=$!
echo "${VLLM_PID}" > logs/vllm_mistral7b.pid
echo "[INFO] Launched our vLLM PID=${VLLM_PID} (Mistral-7B-Instruct-v0.3) on port ${PORT}"

READY=0
for i in $(seq 1 90); do
  if ! kill -0 "${VLLM_PID}" 2>/dev/null; then
    echo "[ERROR] Our vLLM PID=${VLLM_PID} exited early!"
    tail -n 45 logs/vllm_mistral7b.log
    exit 1
  fi
  if curl -s -m 2 "http://127.0.0.1:${PORT}/v1/models" | grep -q 'Mistral-7B-Instruct-v0.3'; then
    echo "[READY] Mistral-7B-Instruct-v0.3 healthy on port ${PORT} after $((i*2))s!"
    READY=1
    break
  fi
  sleep 2
done
if [ "${READY}" -ne 1 ]; then
  echo "[TIMEOUT] Server did not become ready within 180s"
  tail -n 35 logs/vllm_mistral7b.log
  exit 1
fi

python - <<'PY'
import importlib.util, json, sys, time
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

out_path = repo / "outputs/checklists_mistral7b_graphrag.jsonl"
schema_ok = exact_ok = online_viol = prose_clean = 0
prose_flags = {}
lats = []
prompt_toks = []
comp_toks = []
downgrades = []

with out_path.open("w", encoding="utf-8") as fh:
    for gt in top15:
        ctx = m03.serialize_2hop_subgraph(gt, asset_map, max_paths=3)
        payload = {
            "model": "mistralai/Mistral-7B-Instruct-v0.3",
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
        resp = requests.post("http://127.0.0.1:8004/v1/chat/completions", json=payload, timeout=120)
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
        if vo["is_downgrade"]:
            downgrades.append({"rank": gt["rank"], "cve_id": gt["cve_id"], "package": gt["package"], "installed": chk_dict["installed_version"], "fixed": chk_dict["fixed_version"]})

        schema_ok += int(sv)
        exact_ok += int(ex)
        online_viol += int(bool(ov))
        prose_clean += int(bool(pa["clean"]))
        for fl in pa["flags"]:
            prose_flags[fl] = prose_flags.get(fl, 0) + 1
        lats.append(round(lat, 4))
        if usage.get("prompt_tokens") is not None:
            prompt_toks.append(usage["prompt_tokens"])
        if usage.get("completion_tokens") is not None:
            comp_toks.append(usage["completion_tokens"])

        fh.write(json.dumps({
            "rank": gt["rank"], "model_id": "mistralai/Mistral-7B-Instruct-v0.3",
            "cve_id_expected": gt["cve_id"], "package_expected": gt["package"],
            "installed_version_expected": gt["installed_version"], "fixed_version_expected": gt["fixed_version"],
            "affected_assets_expected": gt["affected_assets"],
            "schema_valid": sv, "schema_error": err, "exact_pass": ex,
            "online_command_violations": ov, "prose_audit": pa, "version_order_check": vo,
            "latency_seconds": round(lat, 4), "prompt_tokens": usage.get("prompt_tokens"),
            "completion_tokens": usage.get("completion_tokens"),
            "checklist": chk_dict, "raw_output": raw_out, "context_block": ctx,
        }) + "\n")
        print(f"[mistral7b #{gt['rank']:02d}] {gt['cve_id']} ({gt['package']}) | exact={ex} | prose_clean={pa['clean']} ({pa['flags']}) | lat={lat:.2f}s")

lats.sort()
n = len(lats)
summary = {
    "model_id": "mistralai/Mistral-7B-Instruct-v0.3",
    "mode": "graphrag",
    "count": n,
    "schema_valid_count": schema_ok,
    "exact_pass_count": exact_ok,
    "online_command_violation_count": online_viol,
    "prose_clean_count": prose_clean,
    "prose_flags": prose_flags,
    "downgrade_flags": downgrades,
    "mean_prompt_tokens": round(sum(prompt_toks) / len(prompt_toks), 1) if prompt_toks else 0.0,
    "mean_completion_tokens": round(sum(comp_toks) / len(comp_toks), 1) if comp_toks else 0.0,
    "mean_latency_seconds": round(sum(lats) / n, 3),
    "p50_latency_seconds": round(lats[n // 2], 3),
    "p95_latency_seconds": round(lats[min(n - 1, int(0.95 * (n - 1)))], 3),
}
(repo / "outputs/mistral7b_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print("=== MISTRAL-7B SUMMARY ===")
print(json.dumps(summary, indent=2))
PY
