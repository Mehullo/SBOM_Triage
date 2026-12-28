#!/usr/bin/env bash
set -euo pipefail

# Runs Qwen3.5-9B-Q4_K_M.gguf on CPU (n_gpu_layers=0, 0 GPU memory) against
# the updated v2_final pipeline (outputs/prioritized_risks.json + hardened
# src/03_graphrag_slm.py), writing append-flushed results to
# outputs/checklists_qwen35_9b_graphrag_v2_final.jsonl and evaluating with
# src/04_eval_harness.py (mode="improved").

mkdir -p logs outputs
MODEL_FILE=".cache/models/Qwen3.5-9B-Q4_K_M.gguf"

if [ ! -f "${MODEL_FILE}" ]; then
  echo "[ERROR] Cached model not found: ${MODEL_FILE}" >&2
  exit 1
fi

python -u - <<'PY'
import importlib.util, json, sys
from pathlib import Path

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
print(f"[INFO] Loaded Qwen3.5-9B-Q4_K_M on CPU in {load_time:.2f}s (n_gpu_layers=0, n_threads=16, n_ctx=2048)", flush=True)

risks = m03.load_top_risks(repo / "outputs/prioritized_risks.json", limit=15)
asset_map = m03.load_asset_profiles(repo / "data/asset_profiles.json")
alias_map = eh.build_asset_alias_map(repo / "data/asset_profiles.json")
schema = RemediationChecklist.model_json_schema()

out_path = repo / "outputs/checklists_qwen35_9b_graphrag_v2_final.jsonl"
records = []
lats = []
tps_vals = []
peak_ram = 0.0

with out_path.open("w", encoding="utf-8") as fh:
    for r in risks:
        ctx = m03.serialize_2hop_subgraph(r, asset_map, max_paths=3)
        rec = m03.generate_checklist(llm, r, ctx, schema, max_tokens=512)
        rec["model_key"] = "qwen35_9b"
        rec["model_name"] = "Qwen3.5-9B-Q4_K_M.gguf"
        records.append(rec)
        fh.write(json.dumps(rec) + "\n")
        fh.flush()

        lat = float(rec.get("total_latency_seconds") or 0.0)
        tps = float(rec.get("gen_tokens_per_second") or 0.0)
        rss = float(rec.get("peak_rss_gb") or 0.0)
        lats.append(lat)
        tps_vals.append(tps)
        peak_ram = max(peak_ram, rss)
        sv = bool(rec.get("schema_valid"))
        ov = len(rec.get("online_command_violations") or [])
        print(
            f"[qwen35-9b-v2 #{r['rank']:02d}] {r['cve_id']} ({r['package']}) | "
            f"schema={sv} | online_viol={ov} | lat={lat:.2f}s | {tps:.1f} tok/s | peak={rss:.2f}GB",
            flush=True,
        )

metrics = eh.evaluate_record_set(
    records=records,
    risks=risks,
    mode="improved",
    alias_map=alias_map,
)
gates = metrics["operator_ready_gate_pass_counts"]
lats_sorted = sorted(lats)
n = len(lats_sorted)
summary = {
    "model": "Qwen3.5-9B (CPU, v2_final)",
    "model_id": "unsloth/Qwen3.5-9B-GGUF (Q4_K_M, CPU)",
    "pipeline": "v2_final",
    "count": metrics["count"],
    "schema_valid": metrics["schema_valid_count"],
    "exact_field": metrics["exact_field_match_counts"] if "exact_field_match_counts" in metrics else {},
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
    "mean_latency_seconds": round(sum(lats_sorted) / n, 3) if n else 0.0,
    "p50_latency_seconds": round(lats_sorted[n // 2], 3) if n else 0.0,
    "p95_latency_seconds": round(lats_sorted[min(n - 1, int(0.95 * (n - 1)))], 3) if n else 0.0,
    "mean_gen_tokens_per_second": round(sum(tps_vals) / n, 2) if n else 0.0,
    "peak_rss_gb": round(peak_ram, 3),
}
summary_path = repo / "outputs/qwen35_9b_v2_final_summary.json"
summary_path.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
print("=== QWEN3.5-9B V2_FINAL SUMMARY ===", flush=True)
print(json.dumps(summary, indent=2), flush=True)
PY
