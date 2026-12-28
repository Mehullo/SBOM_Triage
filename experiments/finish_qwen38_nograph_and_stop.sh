#!/usr/bin/env bash
set -u

cleanup_our_vllm() {
  if [ -f logs/vllm_edgesbom.pid ]; then
    OUR_PID="$(cat logs/vllm_edgesbom.pid)"
    if [[ "${OUR_PID}" =~ ^[0-9]+$ ]]; then
      echo "[CLEANUP] Stopping ONLY our vLLM PID=${OUR_PID} ..."
      kill -TERM "${OUR_PID}" 2>/dev/null || true
      sleep 3
      if kill -0 "${OUR_PID}" 2>/dev/null; then
        kill -KILL "${OUR_PID}" 2>/dev/null || true
      fi
      echo "[CLEANUP] Our vLLM PID=${OUR_PID} stopped."
    fi
  fi
  echo "=== POST-RUN NVIDIA-SMI ==="
  nvidia-smi | grep -E 'MiB /|python' || true
}

trap cleanup_our_vllm EXIT

python - <<'PY'
import importlib.util, json, sys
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

rq = load_mod("rq", "experiments/run_qwen38_ceiling.py")
eh = load_mod("eh", "src/04_eval_harness.py")

out_path = repo / "outputs/checklists_qwen38_27b_nograph.jsonl"
existing = rq.load_jsonl(out_path) if out_path.exists() else []
done_ranks = {int(r["rank"]) for r in existing}
print(f"[INFO] Already have {len(existing)} nograph rows: {sorted(done_ranks)}")

prioritized = json.loads((repo / "outputs/prioritized_risks.json").read_text(encoding="utf-8"))
top15 = prioritized["top_15_risks"][:15]
gt_by_rank = {int(r["rank"]): r for r in top15}
alias_map = eh.build_asset_alias_map(repo / "data/asset_profiles.json")
ng_rows = rq.load_jsonl(repo / "outputs/checklists_nograph.jsonl")[:15]
schema = RemediationChecklist.model_json_schema()

with out_path.open("a", encoding="utf-8") as fh:
    for row in ng_rows:
        rank = int(row["rank"])
        if rank in done_ranks:
            continue
        gt = gt_by_rank[rank]
        res = rq.call_vllm("http://127.0.0.1:8003/v1", "Qwen/Qwen3.8-27B-FP8", eh.NOGRAPH_SYSTEM_PROMPT, row["context_block"], schema)
        chk_obj = None
        schema_valid = False
        schema_error = None
        try:
            chk_obj = RemediationChecklist.model_validate_json(res["raw_output"])
            schema_valid = True
        except ValidationError as exc:
            schema_error = str(exc)
        chk_dict = chk_obj.model_dump() if chk_obj is not None else None
        online_hits = eh.detect_online_command_violations(chk_obj, res["raw_output"])
        cve_ok = pkg_ok = fix_ok = inst_ok = assets_ok = False
        if chk_dict is not None:
            cve_ok = chk_dict["cve_id"] == gt["cve_id"]
            pkg_ok = chk_dict["package"] == gt["package"]
            fix_ok = eh.normalize_version(chk_dict["fixed_version"]) == eh.normalize_version(gt["fixed_version"])
            inst_ok = eh.normalize_version(chk_dict["installed_version"]) == eh.normalize_version(gt["installed_version"])
            assets_ok = set(eh.canonicalise_asset(a, alias_map) for a in chk_dict["affected_assets"]) == set(eh.canonicalise_asset(a, alias_map) for a in gt["affected_assets"])
        exact_ok = schema_valid and cve_ok and pkg_ok and fix_ok and assets_ok
        pa = eh.audit_prose_consistency(chk_dict, gt)
        vo = eh.check_fix_version_order(chk_dict["installed_version"] if chk_dict else "", chk_dict["fixed_version"] if chk_dict else "")
        rec = {
            "rank": rank, "mode": "nograph", "model_id": "Qwen/Qwen3.8-27B-FP8",
            "cve_id_expected": gt["cve_id"], "package_expected": gt["package"],
            "installed_version_expected": gt["installed_version"], "fixed_version_expected": gt["fixed_version"],
            "affected_assets_expected": gt["affected_assets"], "schema_valid": schema_valid, "schema_error": schema_error,
            "cve_id_match": cve_ok, "package_match": pkg_ok, "installed_version_match": inst_ok,
            "fixed_version_match": fix_ok, "assets_exact_match": assets_ok, "exact_pass": exact_ok,
            "online_command_violations": online_hits, "prose_audit": pa, "version_order_check": vo,
            "latency_seconds": res["latency_seconds"], "prompt_tokens": res["prompt_tokens"],
            "completion_tokens": res["completion_tokens"], "finish_reason": res["finish_reason"],
            "checklist": chk_dict, "raw_output": res["raw_output"], "context_block": row["context_block"],
        }
        fh.write(json.dumps(rec) + "\n")
        fh.flush()
        print(f"[nograph #{rank:02d}] {gt['cve_id']} ({gt['package']}) | schema={schema_valid} | exact={exact_ok} | prose_clean={pa['clean']} | lat={res['latency_seconds']:.2f}s")

print("[DONE] Total nograph rows:", len(rq.load_jsonl(out_path)))
PY
