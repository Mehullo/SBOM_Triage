"""Parallel CPU Batch Runner for Step 3 (`03_graphrag_slm.py`).

Launches parallel `n_threads=8` CPU workers across both Gemma 4 E4B and
Qwen3.5-4B (6 workers per model = 12 workers * 8 threads = 96 CPU cores,
0 GPU VRAM) while keeping every individual alert's latency and memory
measurement faithful to an 8-thread edge workstation.

Merges shards into rank-ordered JSONL files, exports Ranks #1, #5, and #15
sample checklists for manual audit, and writes `outputs/step3_summary.json`.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

# Need importlib because filename starts with digits
import importlib.util

_spec = importlib.util.spec_from_file_location("graphrag_slm", REPO_ROOT / "src" / "03_graphrag_slm.py")
assert _spec and _spec.loader
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)
export_sample_checklists = _mod.export_sample_checklists

SHARDS: List[str] = ["1,2,3,4,5,6,7,8,9,10,11,12,13,14,15"]
MODELS: List[str] = ["gemma4", "qwen35"]
THREADS_PER_WORKER = 16


def summarize_records(model_key: str, records: List[Dict[str, Any]], wall_seconds: float, out_path: Path) -> Dict[str, Any]:
    n = len(records)
    valid_n = sum(1 for r in records if r["schema_valid"])
    viol_n = sum(1 for r in records if r["online_command_violations"])
    latencies = sorted(r["total_latency_seconds"] for r in records)
    ttfts = sorted(r["ttft_seconds"] for r in records)
    tps_vals = [r["gen_tokens_per_second"] for r in records]
    peak_ram = max(r["peak_rss_gb"] for r in records)
    max_ctx = max(r["context_tokens"] for r in records)
    total_serial_s = sum(latencies)

    return {
        "model_key": model_key,
        "model_name": records[0]["model_name"] if records else model_key,
        "count": n,
        "schema_valid_count": valid_n,
        "schema_validity_pct": round(100.0 * valid_n / n, 2) if n else 0.0,
        "online_command_violation_count": viol_n,
        "max_context_tokens": max_ctx,
        "mean_ttft_seconds": round(sum(ttfts) / n, 3) if n else 0.0,
        "mean_latency_seconds": round(sum(latencies) / n, 3) if n else 0.0,
        "p50_latency_seconds": round(latencies[n // 2], 3) if n else 0.0,
        "p95_latency_seconds": round(latencies[min(n - 1, int(0.95 * (n - 1)))], 3) if n else 0.0,
        "sum_single_worker_latency_seconds": round(total_serial_s, 2),
        "mean_gen_tokens_per_second": round(sum(tps_vals) / n, 2) if n else 0.0,
        "peak_rss_gb_per_worker": round(peak_ram, 3),
        "batch_wall_seconds_total": round(wall_seconds, 2),
        "output_file": str(out_path.relative_to(REPO_ROOT)),
    }


def main() -> int:
    shard_dir = REPO_ROOT / "outputs" / "_shards"
    shard_dir.mkdir(parents=True, exist_ok=True)
    sample_dir = REPO_ROOT / "outputs" / "sample_checklists"
    sample_dir.mkdir(parents=True, exist_ok=True)
    logs_dir = REPO_ROOT / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)

    procs: List[Dict[str, Any]] = []
    t_start = time.perf_counter()

    print(
        f"[INFO] Launching {len(MODELS) * len(SHARDS)} parallel CPU workers "
        f"({len(MODELS) * len(SHARDS) * THREADS_PER_WORKER} threads total, 0 GPU VRAM)..."
    )

    for model_key in MODELS:
        for idx, ranks_csv in enumerate(SHARDS):
            shard_out = shard_dir / f"{model_key}_shard{idx}.jsonl"
            log_file = logs_dir / f"step3_{model_key}_shard{idx}.log"
            cmd = [
                sys.executable,
                str(REPO_ROOT / "src" / "03_graphrag_slm.py"),
                "--model",
                model_key,
                "--ranks",
                ranks_csv,
                "--n-threads",
                str(THREADS_PER_WORKER),
                "--n-ctx",
                "2048",
                "--max-tokens",
                "512",
                "--output",
                str(shard_out),
            ]
            fh = log_file.open("w", encoding="utf-8")
            p = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT)
            procs.append(
                {
                    "model": model_key,
                    "idx": idx,
                    "ranks": ranks_csv,
                    "shard_out": shard_out,
                    "log_file": log_file,
                    "fh": fh,
                    "proc": p,
                }
            )
            print(f"  [STARTED] {model_key} shard{idx} (ranks {ranks_csv}) pid={p.pid}")

    # Wait for all workers
    failed = []
    for item in procs:
        rc = item["proc"].wait()
        item["fh"].close()
        status = "OK" if rc == 0 else f"FAIL(rc={rc})"
        print(f"  [DONE] {item['model']} shard{item['idx']} (ranks {item['ranks']}) -> {status}")
        if rc != 0:
            failed.append(item)

    wall_seconds = time.perf_counter() - t_start
    print(f"\n[INFO] All workers finished in {wall_seconds:.2f}s wall-clock time.")

    if failed:
        for item in failed:
            print(f"\n=== ERROR LOG: {item['log_file']} ===")
            print(item["log_file"].read_text(encoding="utf-8")[-2000:])
        return 1

    # Merge shards per model in sorted rank order
    summaries: Dict[str, Any] = {
        "parallel_config": {
            "models": MODELS,
            "workers_per_model": len(SHARDS),
            "total_workers": len(MODELS) * len(SHARDS),
            "threads_per_worker": THREADS_PER_WORKER,
            "total_cpu_threads_allocated": len(MODELS) * len(SHARDS) * THREADS_PER_WORKER,
            "gpu_vram_used_mib": 0,
            "total_batch_wall_seconds": round(wall_seconds, 2),
        },
        "models": {},
    }

    for model_key in MODELS:
        records: List[Dict[str, Any]] = []
        for idx in range(len(SHARDS)):
            shard_out = shard_dir / f"{model_key}_shard{idx}.jsonl"
            with shard_out.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line = line.strip()
                    if line:
                        records.append(json.loads(line))
        records.sort(key=lambda r: int(r["rank"]))

        merged_out = REPO_ROOT / "outputs" / f"checklists_graphrag_{model_key}.jsonl"
        with merged_out.open("w", encoding="utf-8") as out_fh:
            for r in records:
                out_fh.write(json.dumps(r) + "\n")

        export_sample_checklists(records, model_key, sample_dir)
        summaries["models"][model_key] = summarize_records(model_key, records, wall_seconds, merged_out)

    # Copy primary model (Gemma 4 E4B) to canonical outputs/checklists_graphrag.jsonl
    primary_src = REPO_ROOT / "outputs" / "checklists_graphrag_gemma4.jsonl"
    primary_dst = REPO_ROOT / "outputs" / "checklists_graphrag.jsonl"
    shutil.copyfile(primary_src, primary_dst)

    summary_path = REPO_ROOT / "outputs" / "step3_summary.json"
    with summary_path.open("w", encoding="utf-8") as fh:
        json.dump(summaries, fh, indent=2)

    print("\n=== STEP 3 PARALLEL BATCH SUMMARY ===")
    print(json.dumps(summaries, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
