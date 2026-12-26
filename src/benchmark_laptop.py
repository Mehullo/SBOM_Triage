"""Benchmark `Llama-3.2-3B-Instruct-Q4_K_M.gguf` locally on a Windows laptop.

Runs the exact same 2-hop Graph-Retrieval-Augmented Generation (GraphRAG)
checklists via official `llama.cpp` `llama-server.exe` binaries in two modes:
  - `cpu`: `-ngl 0` (0 VRAM, AMD Ryzen 7 7840HS CPU only)
  - `cuda`: `-ngl 99` (all layers offloaded to NVIDIA GeForce RTX 4050)

Records Time to First Token (TTFT), total latency, generation and overall
tokens/sec, peak process Random Access Memory (RAM), and peak Graphics
Processing Unit (GPU) memory usage into `outputs/laptop_benchmark.json`.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.schemas import RemediationChecklist

DEFAULT_MODEL = REPO_ROOT / ".cache" / "models" / "Llama-3.2-3B-Instruct-Q4_K_M.gguf"
DEFAULT_CPU_BIN = REPO_ROOT / ".cache" / "llama_cpp_win" / "cpu" / "llama-server.exe"
DEFAULT_CUDA_BIN = REPO_ROOT / ".cache" / "llama_cpp_win" / "cuda" / "llama-server.exe"
DEFAULT_CONTEXTS = REPO_ROOT / "outputs" / "checklists_graphrag_llama32_3b.jsonl"
DEFAULT_OUTPUT = REPO_ROOT / "outputs" / "laptop_benchmark.json"

SYSTEM_PROMPT = """You are an offline Operational Technology (OT) security assistant for a UK manufacturing plant.
Return ONLY a valid JSON object matching this exact schema (all 8 fields required):
- "cve_id": string (exact CVE/advisory ID from the context)
- "package": string (exact package name from the context)
- "installed_version": string (exact installed version from the context)
- "fixed_version": string (exact fixed version from the context, or "NO_FIX_AVAILABLE" if none)
- "affected_assets": array of strings (exact asset_id values from the context)
- "operational_impact": string (2-3 short plain-English sentences explaining physical factory risk)
- "offline_upgrade_steps": array of 2-3 short strings (air-gapped repair steps)
- "airgapped_mitigation": array of 2-3 short strings (immediate OT compensating controls)

STRICT RULES:
1. Copy cve_id, package, installed_version, fixed_version, and affected_assets EXACTLY from the provided 2-hop subgraph. Never invent versions or asset names.
2. The shop-floor network is 100% air-gapped. NEVER suggest running online commands (such as apt-get update, apk add, pip install, npm install, curl, wget, or docker pull) directly on the factory gateway. Always rebuild or patch on an isolated staging build host, verify cryptographic checksums, and transfer signed images offline.
3. If fixed_version is "NO_FIX_AVAILABLE", state clearly in offline_upgrade_steps that no upstream fix exists yet and focus on vendor tracking, isolated staging tests, and compensating controls.
4. Use clear British English. Keep every list item concise (under 25 words)."""


def get_gpu_mem_mib() -> Tuple[Optional[int], Optional[int]]:
    """Return (used_mib, total_mib) from `nvidia-smi`, or (None, None) on error."""
    try:
        proc = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=memory.used,memory.total",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout.strip():
            return None, None
        parts = [p.strip() for p in proc.stdout.strip().splitlines()[0].split(",")]
        return int(parts[0]), int(parts[1])
    except Exception:
        return None, None


def wait_for_server(port: int, proc: subprocess.Popen[bytes], timeout_s: float = 90.0) -> float:
    """Poll `/health` until `llama-server.exe` is ready and return startup time."""
    t0 = time.perf_counter()
    url = f"http://127.0.0.1:{port}/health"
    while time.perf_counter() - t0 < timeout_s:
        if proc.poll() is not None:
            raise RuntimeError(f"llama-server exited early with code {proc.returncode}")
        try:
            with urllib.request.urlopen(url, timeout=2) as resp:
                if resp.status == 200:
                    return time.perf_counter() - t0
        except Exception:
            pass
        time.sleep(0.25)
    raise TimeoutError(f"llama-server did not become healthy within {timeout_s}s")


def run_streaming_request(
    port: int,
    user_prompt: str,
    schema: Dict[str, Any],
    max_tokens: int,
    seed: int,
) -> Dict[str, Any]:
    """Send one streaming chat completion request and collect timing metrics."""
    payload = {
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.0,
        "seed": seed,
        "max_tokens": max_tokens,
        "response_format": {"type": "json_object", "schema": schema},
        "stream": True,
        "stream_options": {"include_usage": True},
    }
    req = urllib.request.Request(
        url=f"http://127.0.0.1:{port}/v1/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    t0 = time.perf_counter()
    ttft: Optional[float] = None
    chunks: List[str] = []
    usage: Dict[str, Any] = {}
    timings: Dict[str, Any] = {}

    with urllib.request.urlopen(req, timeout=300) as resp:
        for raw_line in resp:
            line = raw_line.decode("utf-8", errors="replace").strip()
            if not line.startswith("data:"):
                continue
            body = line[5:].strip()
            if body == "[DONE]":
                break
            try:
                evt = json.loads(body)
            except json.JSONDecodeError:
                continue
            if evt.get("usage"):
                usage = evt["usage"]
            if evt.get("timings"):
                timings = evt["timings"]
            choices = evt.get("choices") or []
            if choices:
                delta = (choices[0].get("delta") or {}).get("content") or ""
                if delta:
                    if ttft is None:
                        ttft = time.perf_counter() - t0
                    chunks.append(delta)

    total_s = time.perf_counter() - t0
    if ttft is None:
        ttft = total_s

    raw_text = "".join(chunks).strip()
    schema_valid = False
    try:
        RemediationChecklist.model_validate_json(raw_text)
        schema_valid = True
    except Exception:
        schema_valid = False

    comp_tokens = int(usage.get("completion_tokens") or 0)
    prompt_tokens = int(usage.get("prompt_tokens") or 0)
    gen_window = max(total_s - ttft, 1e-6)
    gen_tps = (
        float(timings["predicted_per_second"])
        if timings.get("predicted_per_second")
        else (comp_tokens / gen_window if comp_tokens > 0 else 0.0)
    )
    prompt_tps = (
        float(timings["prompt_per_second"])
        if timings.get("prompt_per_second")
        else 0.0
    )
    overall_tps = comp_tokens / max(total_s, 1e-6) if comp_tokens > 0 else 0.0

    return {
        "schema_valid": schema_valid,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": comp_tokens,
        "ttft_seconds": round(ttft, 4),
        "total_latency_seconds": round(total_s, 4),
        "gen_tokens_per_second": round(gen_tps, 2),
        "prompt_tokens_per_second": round(prompt_tps, 2),
        "overall_tokens_per_second": round(overall_tps, 2),
    }


def percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, int(round((pct / 100.0) * (len(ordered) - 1)))))
    return ordered[idx]


def run_backend(
    backend: str,
    binary_path: Path,
    model_path: Path,
    contexts: List[Dict[str, Any]],
    n_threads: int,
    n_ctx: int,
    max_tokens: int,
    seed: int,
    port: int,
) -> Dict[str, Any]:
    """Start `llama-server.exe`, run all prompts, measure RAM/VRAM, and stop cleanly."""
    if not binary_path.exists():
        raise FileNotFoundError(f"Binary not found: {binary_path}")
    if not model_path.exists():
        raise FileNotFoundError(f"Model not found: {model_path}")

    ngl = "0" if backend == "cpu" else "99"
    cmd = [
        str(binary_path),
        "-m",
        str(model_path),
        "-c",
        str(n_ctx),
        "-t",
        str(n_threads),
        "-ngl",
        ngl,
        "--port",
        str(port),
        "--host",
        "127.0.0.1",
        "--log-disable",
    ]
    vram_before, vram_total = get_gpu_mem_mib()
    log_path = REPO_ROOT / "logs" / f"laptop_{backend}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)

    with log_path.open("wb") as log_fh:
        proc = subprocess.Popen(
            cmd,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            cwd=str(binary_path.parent),
        )
        try:
            startup_s = wait_for_server(port=port, proc=proc, timeout_s=120.0)
            ps_proc = psutil.Process(proc.pid)
            peak_rss_gb = ps_proc.memory_info().rss / (1024 ** 3)
            vram_peak_mib, _ = get_gpu_mem_mib()

            schema = RemediationChecklist.model_json_schema()
            rows: List[Dict[str, Any]] = []
            for item in contexts:
                res = run_streaming_request(
                    port=port,
                    user_prompt=str(item["context_block"]),
                    schema=schema,
                    max_tokens=max_tokens,
                    seed=seed,
                )
                rss_now = ps_proc.memory_info().rss / (1024 ** 3)
                peak_rss_gb = max(peak_rss_gb, rss_now)
                vram_now, _ = get_gpu_mem_mib()
                if vram_now is not None and (vram_peak_mib is None or vram_now > vram_peak_mib):
                    vram_peak_mib = vram_now

                res["rank"] = int(item["rank"])
                res["cve_id"] = str(item["cve_id_expected"])
                res["package"] = str(item["package_expected"])
                res["server_rss_gb"] = round(rss_now, 3)
                rows.append(res)
                print(
                    f"[{backend.upper()} #{res['rank']:02d}] {res['cve_id']} ({res['package']}) | "
                    f"valid={res['schema_valid']} | TTFT={res['ttft_seconds']:.2f}s | "
                    f"total={res['total_latency_seconds']:.2f}s | {res['gen_tokens_per_second']:.1f} tok/s | "
                    f"RSS={rss_now:.2f}GB"
                )
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()

    lats = [r["total_latency_seconds"] for r in rows]
    ttfts = [r["ttft_seconds"] for r in rows]
    gen_tps = [r["gen_tokens_per_second"] for r in rows]
    ov_tps = [r["overall_tokens_per_second"] for r in rows]
    valid_n = sum(1 for r in rows if r["schema_valid"])
    vram_delta_mib = (
        max(0, vram_peak_mib - vram_before)
        if (vram_peak_mib is not None and vram_before is not None)
        else None
    )

    return {
        "backend": backend,
        "n_gpu_layers": int(ngl),
        "n_threads": n_threads,
        "n_ctx": n_ctx,
        "count": len(rows),
        "startup_seconds": round(startup_s, 3),
        "schema_valid_count": valid_n,
        "schema_validity_pct": round(100.0 * valid_n / len(rows), 2) if rows else 0.0,
        "mean_ttft_seconds": round(sum(ttfts) / len(ttfts), 3) if ttfts else 0.0,
        "mean_latency_seconds": round(sum(lats) / len(lats), 3) if lats else 0.0,
        "p50_latency_seconds": round(percentile(lats, 50), 3),
        "p95_latency_seconds": round(percentile(lats, 95), 3),
        "mean_gen_tokens_per_second": round(sum(gen_tps) / len(gen_tps), 2) if gen_tps else 0.0,
        "mean_overall_tokens_per_second": round(sum(ov_tps) / len(ov_tps), 2) if ov_tps else 0.0,
        "peak_server_rss_gb": round(peak_rss_gb, 3),
        "gpu_vram_before_mib": vram_before,
        "gpu_vram_peak_mib": vram_peak_mib,
        "gpu_vram_delta_mib": vram_delta_mib,
        "gpu_vram_total_mib": vram_total,
        "rows": rows,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Local laptop CPU vs CUDA llama.cpp benchmark.")
    parser.add_argument("--backend", choices=["cpu", "cuda", "both"], default="both")
    parser.add_argument("--limit", type=int, default=3, help="Number of Top-K alerts to run (default: 3).")
    parser.add_argument("--n-threads", type=int, default=8)
    parser.add_argument("--n-ctx", type=int, default=2048)
    parser.add_argument("--max-tokens", type=int, default=512)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--model", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--cpu-bin", type=Path, default=DEFAULT_CPU_BIN)
    parser.add_argument("--cuda-bin", type=Path, default=DEFAULT_CUDA_BIN)
    parser.add_argument("--contexts", type=Path, default=DEFAULT_CONTEXTS)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    contexts = [
        json.loads(line)
        for line in args.contexts.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ][: args.limit]

    results: Dict[str, Any] = {
        "model": args.model.name,
        "limit": args.limit,
        "backends": {},
    }
    if args.backend in ("cpu", "both"):
        results["backends"]["cpu"] = run_backend(
            backend="cpu",
            binary_path=args.cpu_bin,
            model_path=args.model,
            contexts=contexts,
            n_threads=args.n_threads,
            n_ctx=args.n_ctx,
            max_tokens=args.max_tokens,
            seed=args.seed,
            port=18081,
        )
    if args.backend in ("cuda", "both"):
        results["backends"]["cuda"] = run_backend(
            backend="cuda",
            binary_path=args.cuda_bin,
            model_path=args.model,
            contexts=contexts,
            n_threads=args.n_threads,
            n_ctx=args.n_ctx,
            max_tokens=args.max_tokens,
            seed=args.seed,
            port=18082,
        )

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"[OK] Saved laptop benchmark results to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
