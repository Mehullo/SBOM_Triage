"""Re-run gpt-oss-120b Top-15 GraphRAG with max_tokens=2048 (no 512 truncation) on warm port 8004."""

import concurrent.futures
import importlib.util
import json
import sys
import time
from pathlib import Path

import requests
from pydantic import ValidationError

repo = Path(".").resolve()
sys.path.insert(0, str(repo))
from src.schemas import RemediationChecklist


def load_mod(name: str, rel: str):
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
        "max_tokens": 2048,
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
    vo = eh.check_fix_version_order(
        chk_dict["installed_version"] if chk_dict else "",
        chk_dict["fixed_version"] if chk_dict else "",
    )
    return {
        "rank": gt["rank"],
        "model_id": "openai/gpt-oss-120b",
        "cve_id_expected": gt["cve_id"],
        "package_expected": gt["package"],
        "installed_version_expected": gt["installed_version"],
        "fixed_version_expected": gt["fixed_version"],
        "affected_assets_expected": gt["affected_assets"],
        "schema_valid": sv,
        "schema_error": err,
        "exact_pass": ex,
        "online_command_violations": ov,
        "prose_audit": pa,
        "version_order_check": vo,
        "latency_seconds": round(lat, 4),
        "prompt_tokens": usage.get("prompt_tokens"),
        "completion_tokens": usage.get("completion_tokens"),
        "checklist": chk_dict,
        "raw_output": raw_out,
        "context_block": ctx,
    }


t_wall = time.perf_counter()
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
    records = sorted(pool.map(run_one, top15), key=lambda r: r["rank"])
wall_s = round(time.perf_counter() - t_wall, 2)

out_path = repo / "outputs/checklists_gptoss120b_graphrag_v2.jsonl"
with out_path.open("w", encoding="utf-8") as fh:
    for r in records:
        fh.write(json.dumps(r) + "\n")
        print(
            f"[gpt-oss-v2 #{r['rank']:02d}] {r['cve_id_expected']} ({r['package_expected']}) | "
            f"schema={r['schema_valid']} | exact={r['exact_pass']} | "
            f"prose_clean={r['prose_audit']['clean']} ({r['prose_audit']['flags']}) | "
            f"lat={r['latency_seconds']:.2f}s | tok={r['completion_tokens']}"
        )

lats = sorted(r["latency_seconds"] for r in records)
n = len(lats)
prose_flags = {}
downgrades = []
for r in records:
    for fl in r["prose_audit"]["flags"]:
        prose_flags[fl] = prose_flags.get(fl, 0) + 1
    if r["version_order_check"]["is_downgrade"]:
        downgrades.append(
            {
                "rank": r["rank"],
                "cve_id": r["cve_id_expected"],
                "package": r["package_expected"],
                "installed": r["checklist"]["installed_version"],
                "fixed": r["checklist"]["fixed_version"],
            }
        )

summary = {
    "model_id": "openai/gpt-oss-120b",
    "mode": "graphrag",
    "max_tokens": 2048,
    "concurrent_workers": 8,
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
(repo / "outputs/gptoss120b_summary_v2.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print("=== GPT-OSS-120B V2 SUMMARY ===")
print(json.dumps(summary, indent=2))
