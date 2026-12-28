"""Final `v3` run: every model on the GPU, with the corrected fixes and the right prompt per alert.

Run from the repository root after `python src/02_graph_risk.py`, one stage at a time:
  gguf   Llama-3.2-3B first, then the other small `llama.cpp` models (needs a CUDA build)
  9b     Qwen3.5-9B with vLLM
  120b   gpt-oss-120b with vLLM
  27b    Qwen3.8-27B with vLLM: checklists, the context-size sweep, then every judge pair

Writes to `outputs/v3/`. Each stage stops only the vLLM server that it started.
"""

from __future__ import annotations

import concurrent.futures as cf
import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List

import requests
from pydantic import ValidationError

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from src.schemas import RemediationChecklist

OUT = REPO / "outputs" / "v3"
JUDGE = OUT / "judge"
PORT = 8011
URL = f"http://127.0.0.1:{PORT}/v1"
GGUF = {
    "llama32_3b": "Llama-3.2-3B-Instruct-Q4_K_M.gguf",
    "gemma4": "gemma-4-E4B-it-Q4_K_M.gguf",
    "qwen35_4b": "Qwen3.5-4B-Q4_K_M.gguf",
    "qwen3_4b": "Qwen3-4B-Instruct-2507-Q4_K_M.gguf",
    "smollm3_3b": "HuggingFaceTB_SmolLM3-3B-Q4_K_M.gguf",
    "phi4_mini": "Phi-4-mini-instruct-Q4_K_M.gguf",
    "ministral3_3b": "mistralai_Ministral-3-3B-Instruct-2512-Q4_K_M.gguf",
    "granite4_micro": "granite-4.0-micro-Q4_K_M.gguf",
}
VLLM = {
    "9b": ("qwen35_9b", "Qwen/Qwen3.5-9B", ".cache/huggingface", "0.45", 512),
    "120b": ("gptoss120b", "openai/gpt-oss-120b", "../.cache/huggingface", "0.85", 2048),
    "27b": ("qwen38_27b", "Qwen/Qwen3.8-27B-FP8", "../.cache/huggingface", "0.75", 512),
}
ADVICE = ("operational_impact", "offline_upgrade_steps", "airgapped_mitigation")


def load(name: str, rel: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


m03 = load("m03", "src/03_graphrag_slm.py")
RISKS = m03.load_top_risks(REPO / "outputs/prioritized_risks.json", limit=15)
ASSETS = m03.load_asset_profiles(REPO / "data/asset_profiles.json")
SCHEMA = RemediationChecklist.model_json_schema()


def write(path: Path, rows: List[Dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")


def read(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def run_gguf(key: str) -> None:
    llm, load_s = m03.load_llm(REPO / ".cache/models" / GGUF[key], n_ctx=2048, seed=42, n_gpu_layers=-1)
    rows = []
    for risk in RISKS:
        ctx = m03.serialize_2hop_subgraph(risk, ASSETS, max_paths=3)
        rec = m03.generate_checklist(llm, risk, ctx, SCHEMA, max_tokens=512)
        rows.append({**rec, "model_key": key, "model_name": GGUF[key], "device": "GPU", "load_time_seconds": round(load_s, 3)})
    write(OUT / f"checklists_{key}.jsonl", rows)
    mean = sum(r["total_latency_seconds"] for r in rows) / len(rows)
    print(f"[OK] {key}: {sum(r['schema_valid'] for r in rows)}/15 valid, {mean:.2f} s each", flush=True)


def ask(model: str, risk: Dict[str, Any], max_paths: int, max_tokens: int) -> Dict[str, Any]:
    ctx = m03.serialize_2hop_subgraph(risk, ASSETS, max_paths=max_paths)
    payload: Dict[str, Any] = {
        "model": model,
        "messages": [
            {"role": "system", "content": m03.resolve_fix_routing(risk)[1]},
            {"role": "user", "content": ctx},
        ],
        "temperature": 0.0,
        "seed": 42,
        "max_tokens": max_tokens,
        "response_format": {"type": "json_schema", "json_schema": {"name": "RemediationChecklist", "schema": SCHEMA}},
    }
    if model.startswith("Qwen/"):
        payload["chat_template_kwargs"] = {"enable_thinking": False}
    t0 = time.perf_counter()
    resp = requests.post(f"{URL}/chat/completions", json=payload, timeout=180)
    latency = round(time.perf_counter() - t0, 3)
    resp.raise_for_status()
    body = resp.json()
    raw = (body["choices"][0]["message"].get("content") or "").strip()
    try:
        checklist = RemediationChecklist.model_validate_json(raw).model_dump()
    except ValidationError:
        checklist = None
    return {
        "rank": risk["rank"],
        "cve_id_expected": risk["cve_id"],
        "package_expected": risk["package"],
        "installed_version_expected": risk["installed_version"],
        "fixed_version_expected": risk["fixed_version"],
        "affected_assets_expected": risk["affected_assets"],
        "schema_valid": checklist is not None,
        "checklist": checklist,
        "raw_output": raw,
        "context_block": ctx,
        "prompt_tokens": body["usage"]["prompt_tokens"],
        "latency_seconds": latency,
        "model_name": model,
        "device": "GPU",
    }


def run_vllm(key: str, model: str, max_tokens: int, max_paths: int = 3, suffix: str = "") -> None:
    t0 = time.perf_counter()
    with cf.ThreadPoolExecutor(8) as pool:
        rows = list(pool.map(lambda r: ask(model, r, max_paths, max_tokens), RISKS))
    wall = round(time.perf_counter() - t0, 2)
    write(OUT / f"checklists_{key}{suffix}.jsonl", [{**r, "wall_time_seconds": wall} for r in rows])
    print(f"[OK] {key}{suffix}: {sum(r['schema_valid'] for r in rows)}/15 valid, wall {wall} s", flush=True)


def judge(name: str, first: Path, label1: str, second: Path, label2: str) -> str:
    cmd = [sys.executable, "src/05_llm_judge_gptoss.py", "--base-url", URL, "--model-id", VLLM["27b"][1]]
    cmd += ["--model1", str(first), "--model1-label", label1, "--model2", str(second), "--model2-label", label2]
    cmd += ["--output", str(JUDGE / f"{name}.jsonl"), "--summary-output", str(JUDGE / f"{name}_summary.json")]
    cmd += ["--human-sheet", str(JUDGE / f"{name}_human.md"), "--workers", "16"]
    done = subprocess.run(cmd, cwd=REPO, capture_output=True, text=True)
    if done.returncode:
        return f"[FAIL] {name}: {done.stderr[-300:]}"
    wins = json.loads((JUDGE / f"{name}_summary.json").read_text(encoding="utf-8"))["wins"]
    return f"[OK] {name}: {wins}"


def judge_all() -> None:
    jobs = []
    local = {"llama32_3b": "Llama-3.2-3B", "gemma4": "Gemma-4-E4B", "qwen35_9b": "Qwen3.5-9B", "gptoss120b": "gpt-oss-120b"}
    for a, b in (
        ("llama32_3b", "gemma4"), ("llama32_3b", "gptoss120b"), ("gemma4", "gptoss120b"),
        ("llama32_3b", "qwen35_9b"), ("qwen35_9b", "gptoss120b"),
    ):
        jobs.append((f"{a}_vs_{b}", OUT / f"checklists_{a}.jsonl", local[a], OUT / f"checklists_{b}.jsonl", local[b]))

    # Rank 5 is left out for the graph runs: those web chats saw the false `11.0.0` Brotli fix.
    frontier = {"gpt_web": "GPT-6 Luna (web only)", "gpt_graph_web": "GPT-6 Luna (graph + web)", "gemini_graph_web": "Gemini Helium (graph + web)"}
    for mode in ("full", "advice"):
        for name, label in frontier.items():
            theirs = [r for r in read(REPO / f"outputs/frontier/judge/{mode}_{name}.jsonl") if name == "gpt_web" or r["rank"] != 5]
            write(JUDGE / "inputs" / f"{mode}_{name}.jsonl", theirs)
        for key in ("llama32_3b", "qwen35_9b"):
            rows = [
                {
                    "rank": r["rank"],
                    "cve_id_expected": r["cve_id_expected"],
                    "context_block": r["context_block"],
                    "checklist": r["checklist"] if mode == "full" else {k: r["checklist"][k] for k in ADVICE},
                }
                for r in read(OUT / f"checklists_{key}.jsonl")
            ]
            mine = JUDGE / "inputs" / f"{mode}_{key}.jsonl"
            write(mine, rows)
            for name, label in frontier.items():
                jobs.append((f"{mode}_{key}_vs_{name}", mine, local[key], JUDGE / "inputs" / f"{mode}_{name}.jsonl", label))
    with cf.ThreadPoolExecutor(4) as pool:
        for line in pool.map(lambda j: judge(*j), jobs):
            print(line, flush=True)


def main() -> int:
    stage = sys.argv[1]
    if stage == "gguf":
        run_gguf("llama32_3b")
        others = [k for k in GGUF if k != "llama32_3b"]
        with cf.ThreadPoolExecutor(4) as pool:
            codes = list(pool.map(lambda k: subprocess.run([sys.executable, __file__, "one", k]).returncode, others))
        return max(codes)
    if stage == "one":
        run_gguf(sys.argv[2])
        return 0

    key, model, hf_home, memory, max_tokens = VLLM[stage]
    env = {
        **os.environ,
        "HF_HUB_OFFLINE": "1",
        "HF_HOME": str((REPO / hf_home).resolve()),
        "VLLM_CACHE_ROOT": str(REPO / ".cache/vllm"),
        "XDG_CACHE_HOME": str(REPO / ".cache/xdg"),
    }
    cmd = [str(REPO.parent / ".venv/bin/vllm"), "serve", model, "--host", "127.0.0.1", "--port", str(PORT)]
    cmd += ["--max-model-len", "8192", "--max-num-seqs", "64", "--gpu-memory-utilization", memory, "--enable-prefix-caching"]
    if model.startswith("Qwen/"):
        cmd += ["--language-model-only", "--default-chat-template-kwargs", '{"enable_thinking": false}']
    with open(REPO / f"logs/vllm_v3_{key}.log", "w") as log:
        server = subprocess.Popen(cmd, env=env, stdout=log, stderr=log, stdin=subprocess.DEVNULL)
    try:
        t0 = time.time()
        while True:
            if server.poll() is not None or time.time() - t0 > 400:
                print("[FAIL] vLLM did not start; see the log")
                return 1
            try:
                if model in requests.get(f"{URL}/models", timeout=2).text:
                    break
            except requests.RequestException:
                pass
            time.sleep(2)
        print(f"[READY] {model} after {time.time() - t0:.0f} s", flush=True)
        run_vllm(key, model, max_tokens)
        if stage == "27b":
            for k in (4, 5):
                run_vllm(key, model, max_tokens, max_paths=k, suffix=f"_k{k}")
            judge_all()
    finally:
        server.terminate()
        try:
            server.wait(30)
        except subprocess.TimeoutExpired:
            server.kill()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
