#!/usr/bin/env bash
set -euo pipefail

# Downloads unsloth/Qwen3.5-9B-GGUF (Qwen3.5-9B-Q4_K_M.gguf, 5.68 GB) strictly
# inside Mehul/EdgeSBOM-Triage/.cache/models/ and runs Top-15 GraphRAG on CPU
# (n_gpu_layers=0, 0 VRAM — zero risk to shared GPU jobs).

mkdir -p .cache/models outputs logs
MODEL_FILE=".cache/models/Qwen3.5-9B-Q4_K_M.gguf"

if [ ! -f "${MODEL_FILE}" ]; then
  echo "[INFO] Downloading Qwen3.5-9B-Q4_K_M.gguf (5.68 GB) into ${MODEL_FILE} ..."
  curl -fL --retry 3 -o "${MODEL_FILE}" \
    "https://huggingface.co/unsloth/Qwen3.5-9B-GGUF/resolve/main/Qwen3.5-9B-Q4_K_M.gguf"
  echo "[OK] Downloaded $(du -h "${MODEL_FILE}" | cut -f1)"
else
  echo "[INFO] Using cached ${MODEL_FILE} ($(du -h "${MODEL_FILE}" | cut -f1))"
fi

python - <<'PY'
import importlib.util, json, os, sys, time
from pathlib import Path
import psutil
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

model_path = repo / ".cache/models/Qwen3.5-9B-Q4_K_M.gguf"
llm, load_time = m03.load_llm(model_path, n_threads=16, n_ctx=2048, seed=42)
print(f"[INFO] Loaded Qwen3.5-9B-Q4_K_M on CPU in {load_time:.2f}s (n_gpu_layers=0, n_threads=16, n_ctx=2048)")

prioritized = json.loads((repo / "outputs/prioritized_risks.json").read_text(encoding="utf-8"))
top15 = prioritized["top_15_risks"][:15]
asset_map = m03.load_asset_profiles(repo / "data/asset_profiles.json")
alias_map = eh.build_asset_alias_map(repo / "data/asset_profiles.json")
schema = RemediationChecklist.model_json_schema()

out_path = repo / "outputs/checklists_qwen35_9b_graphrag.jsonl"
schema_ok = exact_ok = online_viol = prose_clean = 0
prose_flags = {}
lats = []
tps_vals = []
downgrades = []
peak_ram = 0.0

with out_path.open("w", encoding="utf-8") as fh:
    for gt in top15:
        ctx = m03.serialize_2hop_subgraph(gt, asset_map, max_paths=3)
        rec = m03.generate_checklist(llm, gt, ctx, schema, max_tokens=512)
        chk_dict = rec.get("checklist")
        sv = bool(rec.get("schema_valid"))
        ov = rec.get("online_command_violations") or []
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
        lats.append(rec["total_latency_seconds"])
        tps_vals.append(rec["gen_tokens_per_second"])
        peak_ram = max(peak_ram, rec["peak_rss_gb"])

        rec["model_id"] = "unsloth/Qwen3.5-9B-GGUF (Q4_K_M, CPU)"
        rec["exact_pass"] = ex
        rec["prose_audit"] = pa
        rec["version_order_check"] = vo
        fh.write(json.dumps(rec) + "\n")
        fh.flush()
        print(f"[qwen35-9b #{gt['rank']:02d}] {gt['cve_id']} ({gt['package']}) | exact={ex} | prose_clean={pa['clean']} ({pa['flags']}) | lat={rec['total_latency_seconds']:.2f}s | {rec['gen_tokens_per_second']:.1f} tok/s | peak={rec['peak_rss_gb']:.2f}GB")

lats.sort()
n = len(lats)
summary = {
    "model_id": "unsloth/Qwen3.5-9B-GGUF (Q4_K_M, CPU)",
    "mode": "graphrag",
    "count": n,
    "schema_valid_count": schema_ok,
    "exact_pass_count": exact_ok,
    "online_command_violation_count": online_viol,
    "prose_clean_count": prose_clean,
    "prose_flags": prose_flags,
    "downgrade_flags": downgrades,
    "mean_latency_seconds": round(sum(lats) / n, 3),
    "p50_latency_seconds": round(lats[n // 2], 3),
    "p95_latency_seconds": round(lats[min(n - 1, int(0.95 * (n - 1)))], 3),
    "mean_gen_tokens_per_second": round(sum(tps_vals) / n, 2),
    "peak_rss_gb": round(peak_ram, 3),
}
(repo / "outputs/qwen35_9b_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print("=== QWEN3.5-9B SUMMARY ===")
print(json.dumps(summary, indent=2))
PY
