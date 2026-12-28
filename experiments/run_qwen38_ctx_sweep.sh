#!/usr/bin/env bash
set -euo pipefail

# Runs Qwen3.8-27B-FP8 GraphRAG-only sweep across context caps (MAX_CONTEXT_ASSETS=3,4,5)
# on a single stripped-down vLLM server with --max-model-len 8192.
# Stops only my own PID on exit — never touches any other GPU process.

mkdir -p logs .cache/vllm .cache/xdg outputs

PARENT_DIR="$(cd .. && pwd)"
SBOM_DIR="$(pwd)"
export HF_HOME="${PARENT_DIR}/.cache/huggingface"
export VLLM_CACHE_ROOT="${SBOM_DIR}/.cache/vllm"
export XDG_CACHE_HOME="${SBOM_DIR}/.cache/xdg"
export HF_HUB_OFFLINE=1
export LLM_CONTEXT_LEN="${LLM_CONTEXT_LEN:-8192}"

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

nohup "${PARENT_DIR}/.venv/bin/vllm" serve Qwen/Qwen3.8-27B-FP8 \
  --host 127.0.0.1 \
  --port 8003 \
  --max-model-len "${LLM_CONTEXT_LEN}" \
  --max-num-seqs 1 \
  --gpu-memory-utilization 0.42 \
  --language-model-only \
  --enforce-eager \
  --enable-prefix-caching \
  --default-chat-template-kwargs '{"enable_thinking": false}' \
  > logs/vllm_qwen38_ctx8192.log 2>&1 < /dev/null &

VLLM_PID=$!
echo "${VLLM_PID}" > logs/vllm_edgesbom.pid
echo "[INFO] Launched our vLLM PID=${VLLM_PID} (max-model-len=${LLM_CONTEXT_LEN}) on port 8003"

READY=0
for i in $(seq 1 90); do
  if ! kill -0 "${VLLM_PID}" 2>/dev/null; then
    echo "[ERROR] Our vLLM PID=${VLLM_PID} exited early!"
    tail -n 40 logs/vllm_qwen38_ctx8192.log
    exit 1
  fi
  if curl -s -m 2 http://127.0.0.1:8003/v1/models | grep -q 'Qwen3.8-27B-FP8'; then
    echo "[READY] Qwen3.8-27B-FP8 healthy on port 8003 after $((i*2))s!"
    READY=1
    break
  fi
  sleep 2
done
if [ "${READY}" -ne 1 ]; then
  echo "[TIMEOUT] Server did not become ready within 180s"
  tail -n 35 logs/vllm_qwen38_ctx8192.log
  exit 1
fi

python - <<'PY'
import importlib.util, json, os, sys
from pathlib import Path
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
rq = load_mod("rq", "experiments/run_qwen38_ceiling.py")

prioritized = json.loads((repo / "outputs/prioritized_risks.json").read_text(encoding="utf-8"))
top15 = prioritized["top_15_risks"][:15]
asset_map = m03.load_asset_profiles(repo / "data/asset_profiles.json")
alias_map = eh.build_asset_alias_map(repo / "data/asset_profiles.json")
schema = RemediationChecklist.model_json_schema()

# Sweep GraphRAG-only across (label, max_context_assets, max_tokens) on max-model-len=8192 server
configs = [
    ("ctx2048_k3_ref", 3, 512),
    ("ctx4096_k4", 4, 768),
    ("ctx8192_k5", 5, 1024),
]

sweep_summary = {}
for label, k_assets, max_toks in configs:
    os.environ["MAX_CONTEXT_ASSETS"] = str(k_assets)
    out_path = repo / f"outputs/checklists_qwen38_27b_graphrag_{label}.jsonl"
    schema_ok = exact_ok = online_viol = prose_clean = 0
    prose_flags = {}
    lats = []
    prompt_toks = []
    comp_toks = []
    downgrades = []

    with out_path.open("w", encoding="utf-8") as fh:
        for gt in top15:
            ctx = m03.serialize_2hop_subgraph(gt, asset_map, max_paths=k_assets)
            res = rq.call_vllm(
                "http://127.0.0.1:8003/v1",
                "Qwen/Qwen3.8-27B-FP8",
                m03.resolve_fix_routing(gt)[1],
                ctx,
                schema,
                max_tokens=max_toks,
            )
            chk_obj = None
            sv = False
            try:
                chk_obj = RemediationChecklist.model_validate_json(res["raw_output"])
                sv = True
            except ValidationError:
                pass
            chk_dict = chk_obj.model_dump() if chk_obj is not None else None
            ov = eh.detect_online_command_violations(chk_obj, res["raw_output"])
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
            lats.append(res["latency_seconds"])
            if res["prompt_tokens"] is not None:
                prompt_toks.append(res["prompt_tokens"])
            if res["completion_tokens"] is not None:
                comp_toks.append(res["completion_tokens"])

            fh.write(json.dumps({
                "rank": gt["rank"], "label": label, "max_context_assets": k_assets, "max_tokens": max_toks,
                "cve_id_expected": gt["cve_id"], "package_expected": gt["package"],
                "schema_valid": sv, "exact_pass": ex, "online_command_violations": ov,
                "prose_audit": pa, "version_order_check": vo,
                "latency_seconds": res["latency_seconds"], "prompt_tokens": res["prompt_tokens"],
                "completion_tokens": res["completion_tokens"], "checklist": chk_dict, "context_block": ctx,
            }) + "\n")

    lats.sort()
    n = len(lats)
    sweep_summary[label] = {
        "max_context_assets": k_assets,
        "max_output_tokens": max_toks,
        "server_max_model_len": int(os.environ["LLM_CONTEXT_LEN"]),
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
    print(f"[SWEEP {label}] schema={schema_ok}/15 exact={exact_ok}/15 prose_clean={prose_clean}/15 mean_lat={sweep_summary[label]['mean_latency_seconds']}s prompt_tok={sweep_summary[label]['mean_prompt_tokens']}")

(repo / "outputs/qwen38_ctx_sweep_summary.json").write_text(json.dumps(sweep_summary, indent=2), encoding="utf-8")
print("=== CONTEXT SWEEP SUMMARY ===")
print(json.dumps(sweep_summary, indent=2))
PY
