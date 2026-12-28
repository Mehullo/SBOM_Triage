"""Run stripped-down Qwen3.8-27B-FP8 ceiling comparison via local vLLM server.

Uses the exact same `resolve_fix_routing` prompts, `NOGRAPH_SYSTEM_PROMPT`, `RemediationChecklist`
Pydantic v2 schema, and Top-15 2-hop Graph-Retrieval-Augmented Generation (GraphRAG)
context blocks as my local CPU `llama.cpp` runs so the comparison is strictly
apples-to-apples.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List

import requests
from pydantic import ValidationError

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.schemas import RemediationChecklist


def load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def call_vllm(
    base_url: str,
    model_id: str,
    system_prompt: str,
    user_prompt: str,
    schema: Dict[str, Any],
    max_tokens: int = 512,
    timeout: int = 120,
) -> Dict[str, Any]:
    payload = {
        "model": model_id,
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.0,
        "seed": 42,
        "max_tokens": max_tokens,
        "response_format": {
            "type": "json_schema",
            "json_schema": {
                "name": "RemediationChecklist",
                "schema": schema,
            },
        },
        "chat_template_kwargs": {"enable_thinking": False},
    }
    t0 = time.perf_counter()
    resp = requests.post(f"{base_url}/chat/completions", json=payload, timeout=timeout)
    latency = time.perf_counter() - t0
    resp.raise_for_status()
    data = resp.json()
    choice = data["choices"][0]
    raw_output = (choice["message"].get("content") or "").strip()
    usage = data.get("usage") or {}
    return {
        "raw_output": raw_output,
        "latency_seconds": round(latency, 4),
        "finish_reason": choice.get("finish_reason"),
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
    }


def run_mode(
    mode: str,
    base_url: str,
    model_id: str,
    rows: List[Dict[str, Any]],
    prompt_for: Callable[[Dict[str, Any]], str],
    output_path: Path,
    eh: Any,
    top15: List[Dict[str, Any]],
    alias_map: Dict[str, str],
) -> Dict[str, Any]:
    schema = RemediationChecklist.model_json_schema()
    gt_by_rank = {int(r["rank"]): r for r in top15}

    output_path.parent.mkdir(parents=True, exist_ok=True)
    records: List[Dict[str, Any]] = []

    schema_valid_n = 0
    exact_pass_n = 0
    online_viol_n = 0
    prose_clean_n = 0
    prose_flags: Dict[str, int] = {}

    with output_path.open("w", encoding="utf-8") as fh:
        for row in rows:
            rank = int(row["rank"])
            gt = gt_by_rank[rank]
            ctx = row["context_block"]
            res = call_vllm(base_url, model_id, prompt_for(gt), ctx, schema)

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
                assets_ok = set(eh.canonicalise_asset(a, alias_map) for a in chk_dict["affected_assets"]) == set(
                    eh.canonicalise_asset(a, alias_map) for a in gt["affected_assets"]
                )

            exact_ok = schema_valid and cve_ok and pkg_ok and fix_ok and assets_ok
            pa = eh.audit_prose_consistency(chk_dict, gt)
            vo = eh.check_fix_version_order(
                chk_dict["installed_version"] if chk_dict else "",
                chk_dict["fixed_version"] if chk_dict else "",
            )

            schema_valid_n += int(schema_valid)
            exact_pass_n += int(exact_ok)
            online_viol_n += int(bool(online_hits))
            prose_clean_n += int(bool(pa["clean"]))
            for fl in pa["flags"]:
                prose_flags[fl] = prose_flags.get(fl, 0) + 1

            rec = {
                "rank": rank,
                "mode": mode,
                "model_id": model_id,
                "cve_id_expected": gt["cve_id"],
                "package_expected": gt["package"],
                "installed_version_expected": gt["installed_version"],
                "fixed_version_expected": gt["fixed_version"],
                "affected_assets_expected": gt["affected_assets"],
                "schema_valid": schema_valid,
                "schema_error": schema_error,
                "cve_id_match": cve_ok,
                "package_match": pkg_ok,
                "installed_version_match": inst_ok,
                "fixed_version_match": fix_ok,
                "assets_exact_match": assets_ok,
                "exact_pass": exact_ok,
                "online_command_violations": online_hits,
                "prose_audit": pa,
                "version_order_check": vo,
                "latency_seconds": res["latency_seconds"],
                "prompt_tokens": res["prompt_tokens"],
                "completion_tokens": res["completion_tokens"],
                "finish_reason": res["finish_reason"],
                "checklist": chk_dict,
                "raw_output": res["raw_output"],
                "context_block": ctx,
            }
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            records.append(rec)

            print(
                f"[{mode} #{rank:02d}] {gt['cve_id']} ({gt['package']}) | "
                f"schema={schema_valid} | exact={exact_ok} | prose_clean={pa['clean']} ({pa['flags']}) | "
                f"online_viol={len(online_hits)} | lat={res['latency_seconds']:.2f}s"
            )

    n = len(records)
    latencies = sorted(r["latency_seconds"] for r in records)
    return {
        "mode": mode,
        "count": n,
        "schema_valid_count": schema_valid_n,
        "exact_pass_count": exact_pass_n,
        "hallucination_rate_pct": round(100.0 * (n - exact_pass_n) / n, 2) if n else 0.0,
        "online_command_violation_count": online_viol_n,
        "prose_clean_count": prose_clean_n,
        "prose_flags": prose_flags,
        "mean_latency_seconds": round(sum(latencies) / n, 3) if n else 0.0,
        "p50_latency_seconds": round(latencies[n // 2], 3) if n else 0.0,
        "p95_latency_seconds": round(latencies[min(n - 1, int(0.95 * (n - 1)))], 3) if n else 0.0,
        "output_file": str(output_path),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:8003/v1")
    parser.add_argument("--model-id", default="Qwen/Qwen3.8-27B-FP8")
    parser.add_argument("--limit", type=int, default=15)
    parser.add_argument("--mode", choices=["graphrag", "nograph", "both"], default="both")
    args = parser.parse_args()

    mod03 = load_module("m03", "src/03_graphrag_slm.py")
    eh = load_module("m04", "src/04_eval_harness.py")

    prioritized = json.loads((REPO_ROOT / "outputs/prioritized_risks.json").read_text(encoding="utf-8"))
    top15 = prioritized["top_15_risks"][:15]
    alias_map = eh.build_asset_alias_map(REPO_ROOT / "data/asset_profiles.json")

    gr_rows = load_jsonl(REPO_ROOT / "outputs/checklists_graphrag_llama32_3b.jsonl")[: args.limit]
    ng_rows = load_jsonl(REPO_ROOT / "outputs/checklists_nograph.jsonl")[: args.limit]

    summaries: Dict[str, Any] = {}
    if args.mode in ("graphrag", "both"):
        summaries["graphrag"] = run_mode(
            "graphrag",
            args.base_url,
            args.model_id,
            gr_rows,
            lambda gt: mod03.resolve_fix_routing(gt)[1],
            REPO_ROOT / "outputs/checklists_qwen38_27b_graphrag.jsonl",
            eh,
            top15,
            alias_map,
        )
    if args.mode in ("nograph", "both"):
        summaries["nograph"] = run_mode(
            "nograph",
            args.base_url,
            args.model_id,
            ng_rows,
            lambda _gt: eh.NOGRAPH_SYSTEM_PROMPT,
            REPO_ROOT / "outputs/checklists_qwen38_27b_nograph.jsonl",
            eh,
            top15,
            alias_map,
        )

    out_summary = REPO_ROOT / "outputs/qwen38_27b_summary.json"
    out_summary.write_text(json.dumps(summaries, indent=2), encoding="utf-8")
    print("\n=== QWEN 3.8 27B SUMMARY ===")
    print(json.dumps(summaries, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
