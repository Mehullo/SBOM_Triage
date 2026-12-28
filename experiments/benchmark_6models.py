"""Batched 6-Model CPU Benchmark & Quality Report Generator (EdgeSBOM-Triage).

Downloads 6 modern small open-weight GGUF (Q4_K_M) models into `.cache/models/`
and runs each through `src/03_graphrag_slm.py` on the exact same Top-15 risks
and `resolve_fix_routing` prompts, in batches of 4 parallel workers (`n_threads=4` per model,
`n_gpu_layers=0`, `n_ctx=2048`, `temperature=0.0`, `seed=42`, 0 GPU VRAM).

Produces:
- `outputs/checklists_graphrag_<key>.jsonl` per model
- `outputs/model_reports/<key>_report.md` and `<key>_summary.json` per model
- `outputs/model_reports/all_models_comparison.md` and `.json`
  (including earlier Gemma 4 E4B and Qwen3.5-4B baselines if present)
"""

from __future__ import annotations

import json
import re
import statistics
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = REPO_ROOT / ".cache" / "models"
OUTPUTS_DIR = REPO_ROOT / "outputs"
REPORTS_DIR = OUTPUTS_DIR / "model_reports"
LOGS_DIR = REPO_ROOT / "logs"

BATCH_SIZE = 2
THREADS_PER_MODEL = 16
NUMA_NODES = [0, 1]  # 1 model per NUMA node for identical dedicated hardware & DRAM bandwidth

MODELS: List[Dict[str, str]] = [
    {
        "key": "phi4_mini",
        "name": "Phi-4-Mini-Instruct-Q4_K_M",
        "filename": "Phi-4-mini-instruct-Q4_K_M.gguf",
        "url": "https://huggingface.co/unsloth/Phi-4-mini-instruct-GGUF/resolve/main/Phi-4-mini-instruct-Q4_K_M.gguf",
    },
    {
        "key": "smollm3_3b",
        "name": "SmolLM3-3B-Q4_K_M",
        "filename": "HuggingFaceTB_SmolLM3-3B-Q4_K_M.gguf",
        "url": "https://huggingface.co/bartowski/HuggingFaceTB_SmolLM3-3B-GGUF/resolve/main/HuggingFaceTB_SmolLM3-3B-Q4_K_M.gguf",
    },
    {
        "key": "ministral3_3b",
        "name": "Ministral-3-3B-Instruct-2512-Q4_K_M",
        "filename": "mistralai_Ministral-3-3B-Instruct-2512-Q4_K_M.gguf",
        "url": "https://huggingface.co/bartowski/mistralai_Ministral-3-3B-Instruct-2512-GGUF/resolve/main/mistralai_Ministral-3-3B-Instruct-2512-Q4_K_M.gguf",
    },
    {
        "key": "granite4_micro",
        "name": "IBM-Granite-4.0-Micro-Q4_K_M",
        "filename": "granite-4.0-micro-Q4_K_M.gguf",
        "url": "https://huggingface.co/ibm-granite/granite-4.0-micro-GGUF/resolve/main/granite-4.0-micro-Q4_K_M.gguf",
    },
    {
        "key": "qwen3_4b",
        "name": "Qwen3-4B-Instruct-2507-Q4_K_M",
        "filename": "Qwen3-4B-Instruct-2507-Q4_K_M.gguf",
        "url": "https://huggingface.co/unsloth/Qwen3-4B-Instruct-2507-GGUF/resolve/main/Qwen3-4B-Instruct-2507-Q4_K_M.gguf",
    },
    {
        "key": "llama32_3b",
        "name": "Llama-3.2-3B-Instruct-Q4_K_M",
        "filename": "Llama-3.2-3B-Instruct-Q4_K_M.gguf",
        "url": "https://huggingface.co/bartowski/Llama-3.2-3B-Instruct-GGUF/resolve/main/Llama-3.2-3B-Instruct-Q4_K_M.gguf",
    },
]

SPECULATIVE_CLAIMS = [
    "remote code execution",
    "arbitrary code",
    "crafted http",
    "multipart",
    "denial of service",
    "buffer overflow",
    "sql injection",
    "data exfiltration",
    "memory corruption",
]

US_WORDS = ["unauthorized", "prioritize", "minimize", "optimize", "analyze", "utilize", "defense"]


def jaccard(a: str, b: str) -> float:
    sa = set(re.findall(r"[a-z0-9]+", a.lower()))
    sb = set(re.findall(r"[a-z0-9]+", b.lower()))
    return len(sa & sb) / max(len(sa | sb), 1)


def download_models() -> Dict[str, float]:
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    dl_times: Dict[str, float] = {}
    for m in MODELS:
        dst = MODELS_DIR / m["filename"]
        if dst.exists() and dst.stat().st_size > 1_000_000_000:
            print(f"[SKIP DL] {m['key']} already present ({dst.stat().st_size / (1024**3):.2f} GB)")
            dl_times[m["key"]] = 0.0
            continue
        print(f"[DOWNLOADING] {m['key']} -> {dst.name}")
        t0 = time.perf_counter()
        rc = subprocess.call(["curl", "-fSL", "-C", "-", "-o", str(dst), m["url"]])
        elapsed = time.perf_counter() - t0
        dl_times[m["key"]] = round(elapsed, 2)
        if rc != 0:
            raise RuntimeError(f"Download failed for {m['key']} (rc={rc})")
        print(f"[DL OK] {m['key']} ({dst.stat().st_size / (1024**3):.2f} GB) in {elapsed:.1f}s")
    return dl_times


def audit_model(key: str, display_name: str, jsonl_path: Path, wall_s: float, n_threads: int) -> Dict[str, Any]:
    rows = [json.loads(l) for l in jsonl_path.read_text(encoding="utf-8").splitlines() if l.strip()]
    n = len(rows)
    if n == 0:
        return {"model_key": key, "model_name": display_name, "count": 0, "error": "No rows produced"}

    valid_n = sum(1 for r in rows if r.get("schema_valid"))
    finish_counts = dict(Counter(r.get("finish_reason") for r in rows))
    ctx_t = [r["context_tokens"] for r in rows]
    out_t = [r["completion_tokens"] for r in rows]
    ttft = [r["ttft_seconds"] for r in rows]
    lat = [r["total_latency_seconds"] for r in rows]
    tps = [r["gen_tokens_per_second"] for r in rows]
    rss = [r["peak_rss_gb"] for r in rows]
    online_viol = sum(1 for r in rows if r.get("online_command_violations"))

    exact_cve = exact_pkg = exact_inst = exact_fix = exact_assets = 0
    fix_avail_total = fix_in_steps = 0
    nofix_total = nofix_honest = nofix_contradict = 0
    staging_ok = checksum_ok = vlan_ok = 0
    speculative_rows = 0
    speculative_counter: Counter[str] = Counter()
    gbnf_leak_rows = 0
    gbnf_leak_total = 0
    us_counter: Counter[str] = Counter()
    impacts: List[str] = []
    steps_joined: List[str] = []
    mitigs_joined: List[str] = []
    contradiction_notes: List[str] = []

    for r in rows:
        c = r.get("checklist")
        if not c:
            continue
        if c["cve_id"] == r["cve_id_expected"]:
            exact_cve += 1
        if c["package"] == r["package_expected"]:
            exact_pkg += 1
        if c["installed_version"] == r["installed_version_expected"]:
            exact_inst += 1
        if c["fixed_version"] == r["fixed_version_expected"]:
            exact_fix += 1
        if set(c["affected_assets"]) == set(r["affected_assets_expected"]):
            exact_assets += 1

        prose = c["operational_impact"] + " " + " ".join(c["offline_upgrade_steps"]) + " " + " ".join(c["airgapped_mitigation"])
        prose_l = prose.lower()
        steps_l = " ".join(c["offline_upgrade_steps"]).lower()
        mitig_l = " ".join(c["airgapped_mitigation"]).lower()

        impacts.append(c["operational_impact"])
        steps_joined.append(" ".join(c["offline_upgrade_steps"]))
        mitigs_joined.append(" ".join(c["airgapped_mitigation"]))

        if any(k in steps_l for k in ["staging", "build host", "build server", "build environment"]):
            staging_ok += 1
        if any(k in steps_l for k in ["checksum", "sha-256", "signed", "verify", "verified"]):
            checksum_ok += 1
        if any(k in mitig_l for k in ["vlan", "firewall", "allowlist", "restrict", "limit", "isolat"]):
            vlan_ok += 1

        exp_fix = r["fixed_version_expected"]
        if exp_fix != "NO_FIX_AVAILABLE":
            fix_avail_total += 1
            if exp_fix.lower() in steps_l:
                fix_in_steps += 1
        else:
            nofix_total += 1
            if any(k in steps_l for k in ["no upstream fix", "no fix", "no vendor fix", "no patch", "not yet available", "future "]):
                nofix_honest += 1
            if any(k in steps_l for k in ["latest available", "apply the verified patch", "deploy the patched", "latest version"]):
                nofix_contradict += 1
                contradiction_notes.append(f"Rank #{r['rank']} ({r['package_expected']})")

        row_spec = False
        for claim in SPECULATIVE_CLAIMS:
            if claim in prose_l:
                speculative_counter[claim] += 1
                row_spec = True
        if row_spec:
            speculative_rows += 1

        row_leak = 0
        for s in c["offline_upgrade_steps"] + c["airgapped_mitigation"]:
            if "[" in s or "{" in s or "airgapped_mitigation" in s or "offline_upgrade_steps" in s:
                row_leak += 1
        if row_leak:
            gbnf_leak_rows += 1
            gbnf_leak_total += row_leak

        for w in US_WORDS:
            if w in prose_l:
                us_counter[w] += 1

    def mean_jaccard(items: List[str]) -> float:
        if len(items) < 2:
            return 0.0
        vals = [jaccard(items[i], items[j]) for i in range(len(items)) for j in range(i + 1, len(items))]
        return round(statistics.mean(vals), 3)

    lat_sorted = sorted(lat)
    p95_lat = lat_sorted[min(n - 1, int(0.95 * (n - 1)))]

    return {
        "model_key": key,
        "model_name": display_name,
        "n_threads": n_threads,
        "count": n,
        "wall_clock_seconds": round(wall_s, 2),
        "finish_reasons": finish_counts,
        "schema_valid_count": valid_n,
        "schema_validity_pct": round(100.0 * valid_n / n, 2),
        "exact_grounding": {
            "cve_id": f"{exact_cve}/{n}",
            "package": f"{exact_pkg}/{n}",
            "installed_version": f"{exact_inst}/{n}",
            "fixed_version": f"{exact_fix}/{n}",
            "affected_assets": f"{exact_assets}/{n}",
            "all_5_exact": min(exact_cve, exact_pkg, exact_inst, exact_fix, exact_assets),
        },
        "fix_available_in_steps": f"{fix_in_steps}/{fix_avail_total}",
        "nofix_honest": f"{nofix_honest}/{nofix_total}",
        "nofix_contradictions": nofix_contradict,
        "nofix_contradiction_ranks": contradiction_notes,
        "online_command_violations": online_viol,
        "airgap_cues": {
            "staging": f"{staging_ok}/{n}",
            "checksum_signed": f"{checksum_ok}/{n}",
            "ot_vlan_fw": f"{vlan_ok}/{n}",
        },
        "speculative_exploit_rows": speculative_rows,
        "speculative_exploit_counts": dict(speculative_counter),
        "gbnf_leak_rows": gbnf_leak_rows,
        "gbnf_leak_total": gbnf_leak_total,
        "us_spelling_slips": sum(us_counter.values()),
        "us_spelling_counts": dict(us_counter),
        "jaccard_boilerplate": {
            "impact": mean_jaccard(impacts),
            "steps": mean_jaccard(steps_joined),
            "mitigations": mean_jaccard(mitigs_joined),
        },
        "context_tokens": {"min": min(ctx_t), "median": int(statistics.median(ctx_t)), "max": max(ctx_t)},
        "completion_tokens": {"min": min(out_t), "median": int(statistics.median(out_t)), "max": max(out_t)},
        "ttft_seconds": {
            "min": round(min(ttft), 2),
            "p50": round(statistics.median(ttft), 2),
            "mean": round(statistics.mean(ttft), 2),
            "max": round(max(ttft), 2),
        },
        "latency_seconds": {
            "min": round(min(lat), 2),
            "p50": round(statistics.median(lat), 2),
            "mean": round(statistics.mean(lat), 2),
            "p95": round(p95_lat, 2),
            "max": round(max(lat), 2),
            "sum_seconds": round(sum(lat), 2),
        },
        "gen_tokens_per_second": {
            "min": round(min(tps), 2),
            "median": round(statistics.median(tps), 2),
            "mean": round(statistics.mean(tps), 2),
            "max": round(max(tps), 2),
        },
        "peak_rss_gb": round(max(rss), 3),
        "jsonl_path": str(jsonl_path.relative_to(REPO_ROOT)),
    }


def write_model_report(summary: Dict[str, Any], out_md: Path) -> None:
    if summary.get("count", 0) == 0:
        out_md.write_text(f"# Report: {summary['model_name']}\n\n**Status:** Failed — {summary.get('error', 'unknown')}\n", encoding="utf-8")
        return

    eg = summary["exact_grounding"]
    ac = summary["airgap_cues"]
    jb = summary["jaccard_boilerplate"]
    lines = [
        f"# Quality & Runtime Report — {summary['model_name']}",
        "",
        f"- **Model Key:** `{summary['model_key']}` | **CPU Threads:** `{summary['n_threads']}` (`NUMA node {summary.get('numa_node', 'unpinned')}`, `n_gpu_layers=0`, `0 MiB` VRAM)",
        f"- **Alerts Processed:** `{summary['count']}` | **Wall-Clock Runtime:** **`{summary['wall_clock_seconds']}s`** ({summary['wall_clock_seconds']/60:.2f} min)",
        f"- **Output File:** `{summary['jsonl_path']}`",
        "",
        "## Quality & Safety Metrics",
        "| Metric | Result |",
        "| :--- | :--- |",
        f"| Pydantic v2 Schema Validity | **{summary['schema_valid_count']}/{summary['count']} ({summary['schema_validity_pct']}%)** |",
        f"| Finish Reasons | `{summary['finish_reasons']}` |",
        f"| Exact Grounding (`cve`, `pkg`, `inst`, `fix`, `assets`) | `{eg['cve_id']}`, `{eg['package']}`, `{eg['installed_version']}`, `{eg['fixed_version']}`, `{eg['affected_assets']}` |",
        f"| Fix-Available Named in Steps | `{summary['fix_available_in_steps']}` |",
        f"| `NO_FIX_AVAILABLE` Honest Wording | `{summary['nofix_honest']}` (`{summary['nofix_contradictions']}` contradictions: {summary['nofix_contradiction_ranks'] or 'None'}) |",
        f"| Online-Command Violations | **`{summary['online_command_violations']}/{summary['count']}`** |",
        f"| Air-Gap Cues (staging / checksum / VLAN-FW) | `{ac['staging']}` / `{ac['checksum_signed']}` / `{ac['ot_vlan_fw']}` |",
        f"| Speculative Exploit Claims | `{summary['speculative_exploit_rows']}/{summary['count']}` rows `{summary['speculative_exploit_counts']}` |",
        f"| GBNF Grammar Leaks | `{summary['gbnf_leak_rows']}/{summary['count']}` rows (`{summary['gbnf_leak_total']}` total tokens) |",
        f"| British English Slips (US spelling) | `{summary['us_spelling_slips']}` `{summary['us_spelling_counts']}` |",
        f"| Boilerplate Jaccard (impact / steps / mitig) | `{jb['impact']}` / `{jb['steps']}` / `{jb['mitigations']}` |",
        "",
        "## Runtime & Memory Metrics",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Context Tokens (min / med / max) | `{summary['context_tokens']['min']} / {summary['context_tokens']['median']} / {summary['context_tokens']['max']}` |",
        f"| Completion Tokens (min / med / max) | `{summary['completion_tokens']['min']} / {summary['completion_tokens']['median']} / {summary['completion_tokens']['max']}` |",
        f"| TTFT (s) (min / p50 / mean / max) | `{summary['ttft_seconds']['min']} / {summary['ttft_seconds']['p50']} / {summary['ttft_seconds']['mean']} / {summary['ttft_seconds']['max']}` |",
        f"| Total Latency (s) (p50 / mean / p95 / max) | `{summary['latency_seconds']['p50']} / {summary['latency_seconds']['mean']} / {summary['latency_seconds']['p95']} / {summary['latency_seconds']['max']}` |",
        f"| Generation Speed (tok/s) (min / med / mean / max) | `{summary['gen_tokens_per_second']['min']} / {summary['gen_tokens_per_second']['median']} / {summary['gen_tokens_per_second']['mean']} / {summary['gen_tokens_per_second']['max']}` |",
        f"| Peak RSS Memory (GB) | **`{summary['peak_rss_gb']} GB`** |",
    ]
    out_md.write_text("\n".join(lines) + "\n", encoding="utf-8")


def run_batch(batch: List[Dict[str, str]], batch_idx: int) -> Dict[str, Dict[str, Any]]:
    print(f"\n=== BATCH {batch_idx}: {[m['key'] for m in batch]} ({len(batch)} models * {THREADS_PER_MODEL} cores = {len(batch)*THREADS_PER_MODEL} cores) ===")
    running = []
    for slot_idx, m in enumerate(batch):
        numa_node = NUMA_NODES[slot_idx % len(NUMA_NODES)]
        out_jsonl = OUTPUTS_DIR / f"checklists_graphrag_{m['key']}.jsonl"
        log_path = LOGS_DIR / f"bench6_{m['key']}.log"
        model_path = MODELS_DIR / m["filename"]
        cmd = [
            "numactl",
            f"--cpunodebind={numa_node}",
            f"--membind={numa_node}",
            sys.executable,
            str(REPO_ROOT / "src" / "03_graphrag_slm.py"),
            "--model",
            "gemma4",  # overridden by --model-path
            "--model-path",
            str(model_path),
            "--limit",
            "15",
            "--n-threads",
            str(THREADS_PER_MODEL),
            "--n-ctx",
            "2048",
            "--max-tokens",
            "512",
            "--output",
            str(out_jsonl),
        ]
        fh = log_path.open("w", encoding="utf-8")
        t0 = time.perf_counter()
        p = subprocess.Popen(cmd, stdout=fh, stderr=subprocess.STDOUT)
        running.append({"model": m, "numa_node": numa_node, "proc": p, "fh": fh, "t0": t0, "out_jsonl": out_jsonl, "log_path": log_path})
        print(f"  [STARTED] {m['key']} (NUMA node {numa_node}, {THREADS_PER_MODEL} cores) pid={p.pid} -> {out_jsonl.name}")

    results: Dict[str, Dict[str, Any]] = {}
    while running:
        still = []
        for item in running:
            rc = item["proc"].poll()
            if rc is None:
                still.append(item)
                continue
            item["fh"].close()
            wall_s = time.perf_counter() - item["t0"]
            m = item["model"]
            if rc == 0 and item["out_jsonl"].exists():
                summary = audit_model(m["key"], m["name"], item["out_jsonl"], wall_s, THREADS_PER_MODEL)
                summary["numa_node"] = item["numa_node"]
                print(
                    f"  [DONE OK] {m['key']} (NUMA {item['numa_node']}) wall={wall_s:.1f}s | valid={summary['schema_valid_count']}/15 | "
                    f"gbnf_leaks={summary['gbnf_leak_rows']}/15 | spec={summary['speculative_exploit_rows']}/15 | "
                    f"rss={summary['peak_rss_gb']}GB"
                )
            else:
                tail = item["log_path"].read_text(encoding="utf-8")[-800:] if item["log_path"].exists() else ""
                summary = {
                    "model_key": m["key"],
                    "model_name": m["name"],
                    "numa_node": item["numa_node"],
                    "count": 0,
                    "wall_clock_seconds": round(wall_s, 2),
                    "error": f"rc={rc}: {tail}",
                }
                print(f"  [FAILED] {m['key']} (NUMA {item['numa_node']}) rc={rc} wall={wall_s:.1f}s")
            results[m["key"]] = summary
            (REPORTS_DIR / f"{m['key']}_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
            write_model_report(summary, REPORTS_DIR / f"{m['key']}_report.md")
        running = still
        if running:
            time.sleep(5)
    return results


def write_master_comparison(all_summaries: List[Dict[str, Any]], total_wall_s: float) -> None:
    md = [
        "# All-Models Comparison Report (EdgeSBOM-Triage Step 3)",
        "",
        f"- **6-Model Benchmark Wall Time:** `{total_wall_s:.1f}s` ({total_wall_s/60:.2f} min) — batches of {BATCH_SIZE} (1 model per NUMA node via `numactl`), `{THREADS_PER_MODEL}` CPU cores/model, `0 MiB` GPU VRAM",
        "",
        "| Model (`Q4_K_M`) | Cores | Wall (min) | Valid | Exact 5-Field | `NO_FIX` Honest | Speculative Claims | GBNF Leaks | Online Viol | Mean Lat (s) | Gen tok/s | Peak RSS (GB) |",
        "| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |",
    ]
    for s in all_summaries:
        if s.get("count", 0) == 0:
            md.append(f"| {s['model_name']} | {THREADS_PER_MODEL} | {s.get('wall_clock_seconds', 0)/60:.1f} | **FAIL** | — | — | — | — | — | — | — | — |")
            continue
        md.append(
            f"| **{s['model_name']}** | {s['n_threads']} | {s['wall_clock_seconds']/60:.1f} | "
            f"{s['schema_valid_count']}/{s['count']} | {s['exact_grounding']['all_5_exact']}/{s['count']} | "
            f"{s['nofix_honest']} | {s['speculative_exploit_rows']}/{s['count']} | "
            f"{s['gbnf_leak_rows']}/{s['count']} ({s['gbnf_leak_total']}) | {s['online_command_violations']}/{s['count']} | "
            f"{s['latency_seconds']['mean']:.1f} | {s['gen_tokens_per_second']['mean']:.2f} | {s['peak_rss_gb']:.2f} |"
        )

    (REPORTS_DIR / "all_models_comparison.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    (REPORTS_DIR / "all_models_comparison.json").write_text(
        json.dumps({"total_6model_wall_seconds": round(total_wall_s, 2), "models": all_summaries}, indent=2),
        encoding="utf-8",
    )


def main() -> int:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    OUTPUTS_DIR.mkdir(parents=True, exist_ok=True)

    t_all = time.perf_counter()
    dl_times = download_models()
    print(f"[INFO] Downloads ready: {dl_times}")

    new_summaries: Dict[str, Dict[str, Any]] = {}
    batches = [MODELS[i : i + BATCH_SIZE] for i in range(0, len(MODELS), BATCH_SIZE)]
    for b_idx, batch in enumerate(batches, 1):
        new_summaries.update(run_batch(batch, b_idx))

    total_wall = time.perf_counter() - t_all

    # Include earlier Gemma 4 E4B & Qwen3.5-4B baselines in master comparison table
    combined: List[Dict[str, Any]] = []
    for base_key, base_name, base_threads in [
        ("gemma4", "Gemma-4-E4B-it-Q4_K_M (baseline)", 16),
        ("qwen35", "Qwen3.5-4B-Q4_K_M (baseline)", 16),
    ]:
        p = OUTPUTS_DIR / f"checklists_graphrag_{base_key}.jsonl"
        if p.exists():
            rows = [json.loads(l) for l in p.read_text(encoding="utf-8").splitlines() if l.strip()]
            s = audit_model(base_key, base_name, p, sum(r["total_latency_seconds"] for r in rows), base_threads)
            combined.append(s)

    for m in MODELS:
        if m["key"] in new_summaries:
            combined.append(new_summaries[m["key"]])

    write_master_comparison(combined, total_wall)
    print(f"\n=== ALL 6 MODELS COMPLETE in {total_wall:.1f}s ({total_wall/60:.2f} min) ===")
    print((REPORTS_DIR / "all_models_comparison.md").read_text(encoding="utf-8"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
