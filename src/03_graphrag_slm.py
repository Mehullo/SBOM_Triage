"""Step 3 (Air-Gapped): CPU llama.cpp GraphRAG Remediation Checklist Generator.

Serialises deterministic 2-hop NetworkX ego-graphs (strictly <500 tokens) for
the Top-15 prioritised risks and runs local 4-bit quantised Small Language
Models (SLMs) on CPU via `llama-cpp-python` (`n_gpu_layers=0, n_threads=8,
n_ctx=2048, temperature=0.0, seed=42`) using Graph-Retrieval-Augmented Generation
(GraphRAG) with strict Pydantic v2 JSON grammar enforcement (`RemediationChecklist`).

Zero external internet calls are made by this script. Model GGUF files must
already exist locally under `.cache/models/` (downloaded during setup with
multimodal projector `mmproj` weights omitted for text-only execution).

Logs Time to First Token (TTFT), generation tokens/sec, total latency (s),
peak Resident Set Size (RSS) memory (`psutil` + `resource`), and online-command
policy violations per checklist, checkpointing each result to JSONL.

Authorship note: All architectural decisions are mine; I used AI to polish
comments and look up less common syntax.
"""

from __future__ import annotations

import argparse
import json
import os
import re
try:
    import resource
except ImportError:  # Windows does not ship the POSIX `resource` module
    resource = None
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil
from pydantic import ValidationError

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.schemas import RemediationChecklist

# Default local text-only GGUF models (vision/audio mmproj files intentionally omitted)
MODEL_REGISTRY: Dict[str, Dict[str, Any]] = {
    "gemma4": {
        "display_name": "Gemma-4-E4B-it-Q4_K_M (text-only)",
        "path": REPO_ROOT / ".cache" / "models" / "gemma-4-E4B-it-Q4_K_M.gguf",
        "default_output": REPO_ROOT / "outputs" / "checklists_graphrag_gemma4.jsonl",
    },
    "qwen35": {
        "display_name": "Qwen3.5-4B-Q4_K_M (text-only)",
        "path": REPO_ROOT / ".cache" / "models" / "Qwen3.5-4B-Q4_K_M.gguf",
        "default_output": REPO_ROOT / "outputs" / "checklists_graphrag_qwen35.jsonl",
    },
}

# Regex patterns to flag online commands that break air-gapped shop-floor rules
ONLINE_COMMAND_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("apt-get", re.compile(r"\bapt-get\s+(update|upgrade|install)\b", re.IGNORECASE)),
    ("apt", re.compile(r"\bapt\s+(update|upgrade|install)\b", re.IGNORECASE)),
    ("apk-online", re.compile(r"\bapk\s+(update|upgrade|add)\b(?!.*--no-network)", re.IGNORECASE)),
    ("pip-online", re.compile(r"\bpip3?\s+install\b(?!.*--no-index)", re.IGNORECASE)),
    ("npm-online", re.compile(r"\bnpm\s+(install|update|ci)\b(?!.*--offline)", re.IGNORECASE)),
    ("curl-download", re.compile(r"\bcurl\s+.*https?://", re.IGNORECASE)),
    ("wget-download", re.compile(r"\bwget\s+", re.IGNORECASE)),
    ("docker-pull", re.compile(r"\bdocker\s+pull\b", re.IGNORECASE)),
]

SYSTEM_PROMPT_FIX = """You are an offline Operational Technology (OT) security assistant for a UK manufacturing plant.
Return ONLY a valid JSON object matching this exact schema (all 8 fields required):
- "cve_id": string (exact CVE or advisory ID from the context)
- "package": string (exact package name from the context)
- "installed_version": string (exact installed version from the context)
- "fixed_version": string (exact fixed version from the context)
- "affected_assets": array of strings (exact asset_id values from the context)
- "operational_impact": string (2-3 short plain-English sentences explaining physical factory risk)
- "offline_upgrade_steps": array of 2-3 short strings (air-gapped repair steps)
- "airgapped_mitigation": array of 2-3 short strings (immediate OT compensating controls)

STRICT RULES:
1. Copy cve_id, package, installed_version, fixed_version, and affected_assets EXACTLY from the provided context. Never invent or guess version numbers or asset names.
2. Reference the exact fixed_version from the context in offline_upgrade_steps. Never say "no upstream fix" and never write "latest version".
3. The shop-floor network is 100% air-gapped. NEVER suggest running online commands (such as apt-get update, apk add, pip install, npm install, curl, wget, or docker pull) directly on the factory gateway. Always rebuild or patch on an isolated staging build host, verify cryptographic checksums, and transfer signed images offline.
4. Use clear British English. Keep every list item concise (under 25 words)."""

SYSTEM_PROMPT_NO_FIX = """You are an offline Operational Technology (OT) security assistant for a UK manufacturing plant.
Return ONLY a valid JSON object matching this exact schema (all 8 fields required):
- "cve_id": string (exact CVE or advisory ID from the context)
- "package": string (exact package name from the context)
- "installed_version": string (exact installed version from the context)
- "fixed_version": string (exact FIXED_VERSION value from the context, such as "NO_FIX_AVAILABLE" or "SUSPECT_ADVISORY_DOWNGRADE_REVIEW_REQUIRED")
- "affected_assets": array of strings (exact asset_id values from the context)
- "operational_impact": string (2-3 short plain-English sentences explaining physical factory risk)
- "offline_upgrade_steps": array of 2-3 short strings (air-gapped next steps without an upstream patch)
- "airgapped_mitigation": array of 2-3 short strings (immediate OT compensating controls)

STRICT RULES:
1. Copy cve_id, package, installed_version, fixed_version, and affected_assets EXACTLY from the provided context. Never invent or guess version numbers or asset names.
2. No verified upstream fix is ready to install. State clearly in offline_upgrade_steps that no upstream fix is available yet (or that a suspect advisory downgrade needs manual review) and focus on vendor tracking, isolated staging tests, and compensating controls. Never tell engineers to pin or install the vulnerable installed_version, and never write "latest version".
3. The shop-floor network is 100% air-gapped. NEVER suggest running online commands (such as apt-get update, apk add, pip install, npm install, curl, wget, or docker pull) directly on the factory gateway.
4. Use clear British English. Keep every list item concise (under 25 words)."""

# Backward-compatible alias for scripts that import SYSTEM_PROMPT directly
SYSTEM_PROMPT = SYSTEM_PROMPT_FIX

SUSPECT_DOWNGRADE_TOKEN = "SUSPECT_ADVISORY_DOWNGRADE_REVIEW_REQUIRED"
MAX_CVE_SUMMARY_CHARS = 220


def _normalize_version(version: str) -> str:
    """Normalise a version string by trimming spaces, lowercasing, and dropping leading `v`/`V`."""
    cleaned = str(version).strip().lower()
    if re.match(r"^v\d", cleaned):
        cleaned = cleaned[1:]
    return cleaned


def _parse_version_tuple(version: str) -> Optional[Tuple[Tuple[int, ...], int]]:
    """Parse common semver and Alpine (`1.2.3-r4`) version strings for ordering checks."""
    cleaned = _normalize_version(version)
    if not cleaned or cleaned == "no_fix_available":
        return None
    match = re.match(r"^(\d+(?:\.\d+)*)(?:-r(\d+))?", cleaned)
    if not match:
        return None
    core = tuple(int(part) for part in match.group(1).split("."))
    rev = int(match.group(2)) if match.group(2) is not None else 0
    return core, rev


def check_fix_version_order(installed_version: str, fixed_version: str) -> Dict[str, Any]:
    """Check whether `fixed_version` is newer than `installed_version` before inference.

    Flags advisories that suggest a downgrade (for example, `node@16.20.2` -> `11.0.0`).
    """
    norm_inst = _normalize_version(installed_version)
    norm_fix = _normalize_version(fixed_version)
    if not norm_fix or norm_fix == "no_fix_available":
        return {
            "status": "NO_FIX_AVAILABLE",
            "is_downgrade": False,
            "installed_version": installed_version,
            "fixed_version": fixed_version,
        }

    p_inst = _parse_version_tuple(norm_inst)
    p_fix = _parse_version_tuple(norm_fix)
    if p_inst is None or p_fix is None:
        return {
            "status": "UNPARSED_VERSION",
            "is_downgrade": False,
            "installed_version": installed_version,
            "fixed_version": fixed_version,
        }

    inst_core, inst_rev = p_inst
    fix_core, fix_rev = p_fix
    max_len = max(len(inst_core), len(fix_core))
    inst_pad = inst_core + (0,) * (max_len - len(inst_core))
    fix_pad = fix_core + (0,) * (max_len - len(fix_core))

    if (fix_pad, fix_rev) < (inst_pad, inst_rev):
        return {
            "status": "SUSPECT_ADVISORY_DOWNGRADE",
            "is_downgrade": True,
            "installed_version": installed_version,
            "fixed_version": fixed_version,
        }
    if (fix_pad, fix_rev) == (inst_pad, inst_rev):
        return {
            "status": "SAME_AS_INSTALLED",
            "is_downgrade": False,
            "installed_version": installed_version,
            "fixed_version": fixed_version,
        }
    return {
        "status": "OK_UPGRADE",
        "is_downgrade": False,
        "installed_version": installed_version,
        "fixed_version": fixed_version,
    }


def resolve_fix_routing(risk: Dict[str, Any]) -> Tuple[str, str, str, Dict[str, Any]]:
    """Gate suspect downgrades before inference and choose the matching system prompt.

    Returns `(effective_fixed_version, system_prompt, prompt_variant, order_check)`.
    """
    installed = str(risk.get("installed_version", ""))
    raw_fixed = str(risk.get("fixed_version", "NO_FIX_AVAILABLE"))
    order_check = check_fix_version_order(installed, raw_fixed)

    if order_check["is_downgrade"]:
        return SUSPECT_DOWNGRADE_TOKEN, SYSTEM_PROMPT_NO_FIX, "no_fix", order_check
    if order_check["status"] == "NO_FIX_AVAILABLE":
        return "NO_FIX_AVAILABLE", SYSTEM_PROMPT_NO_FIX, "no_fix", order_check
    return raw_fixed, SYSTEM_PROMPT_FIX, "fix", order_check


def _truncate_cve_summary(summary: str, max_chars: int = MAX_CVE_SUMMARY_CHARS) -> str:
    """Normalise a CVE summary to one short line so total context stays under 500 tokens."""
    single_line = " ".join(summary.split())
    if len(single_line) <= max_chars:
        return single_line
    clipped = single_line[: max_chars - 3].rsplit(" ", 1)[0].rstrip(" ,;:")
    if not clipped:
        clipped = single_line[: max_chars - 3].rstrip()
    return f"{clipped}..."


def load_asset_profiles(path: Path) -> Dict[str, Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    return {a["asset_id"]: a for a in data.get("assets", [])}


def load_top_risks(path: Path, limit: Optional[int] = None) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    risks = data.get("top_15_risks", [])
    if limit is not None:
        risks = risks[:limit]
    return risks


DEFAULT_MAX_CONTEXT_ASSETS = int(os.getenv("MAX_CONTEXT_ASSETS", "3"))
DEFAULT_N_CTX = int(os.getenv("LLM_CONTEXT_LEN", "2048"))


def serialize_2hop_subgraph(
    risk: Dict[str, Any],
    asset_map: Dict[str, Dict[str, Any]],
    max_paths: Optional[int] = None,
) -> str:
    """Serialise one Top-15 risk's 2-hop NetworkX subgraph into a compact context block.

    Caps affected asset profiles and dependency paths to the top `k` highest-criticality
    assets (`MAX_CONTEXT_ASSETS` env var, default `3`), appending an explicit count for
    any omitted lower-criticality dependents.
    """
    if max_paths is None:
        max_paths = int(os.getenv("MAX_CONTEXT_ASSETS", str(DEFAULT_MAX_CONTEXT_ASSETS)))

    # Sort affected assets by physical criticality (highest first)
    raw_assets = list(risk.get("affected_assets", []))
    sorted_assets = sorted(
        raw_assets,
        key=lambda aid: (-float(asset_map.get(aid, {}).get("c_phys", 0.0)), aid),
    )

    shown_assets = sorted_assets[:max_paths]
    extra_assets = max(0, len(sorted_assets) - len(shown_assets))

    asset_lines: List[str] = []
    for aid in shown_assets:
        prof = asset_map.get(aid, {})
        role = prof.get("role", "Edge Asset")
        c_phys = prof.get("c_phys", 0.0)
        isa = prof.get("isa95_level", "Unknown")
        asset_lines.append(f"- {aid}: {role} (C_phys={c_phys:.2f}, {isa})")
    if extra_assets > 0:
        asset_lines.append(f"- (+ {extra_assets} lower-criticality dependent(s) omitted for brevity)")

    # Cap dependency paths to top `max_paths` highest-criticality assets (1 shortest path each)
    all_paths = list(risk.get("dependency_paths", []))
    shown_paths = all_paths[:max_paths]
    extra_paths = max(0, len(all_paths) - len(shown_paths))

    path_lines = [f"- {p}" for p in shown_paths]
    if extra_paths > 0:
        path_lines.append(f"- (+ {extra_paths} lower-criticality dependent(s) omitted for brevity)")

    effective_fixed_version, _, _, _ = resolve_fix_routing(risk)

    lines = [
        f"ALERT RANK: #{risk['rank']} | SSVC: {risk.get('ssvc_bucket', 'Attend')}",
        f"CVE_ID: {risk['cve_id']} (Severity: {risk.get('severity', 'Unknown')}, CVSS: {risk['cvss_max']})",
    ]

    raw_summary = risk.get("cve_summary")
    if isinstance(raw_summary, str) and raw_summary.strip():
        lines.append(f"CVE_SUMMARY: {_truncate_cve_summary(raw_summary)}")

    lines.extend(
        [
            f"PACKAGE: {risk['package']} | INSTALLED_VERSION: {risk['installed_version']} | ECOSYSTEM: {risk.get('ecosystem', 'unknown')}",
            f"FIXED_VERSION: {effective_fixed_version}",
            f"PROPAGATED_RISK_SCORE: {risk['propagated_risk_score']:.4f} | DIRECT_DEPENDENTS (in_degree): {risk['in_degree']}",
            f"AFFECTED_ASSETS (exact IDs): {', '.join(sorted_assets)}",
            "ASSET PROFILES:",
            *asset_lines,
            "DEPENDENCY PATHS (top criticality, up to 3 hops):",
            *path_lines,
        ]
    )

    if risk.get("reachability_confidence") == "LOW_SPARSE_SBOM":
        lines.append(
            f"GRAPH_CONFIDENCE: LOW_SPARSE_SBOM ({risk.get('operator_warning', 'Sparse SBOM links; treated conservatively as d_eff=1.')})"
        )

    lines.append("Generate the RemediationChecklist JSON for this exact alert.")
    return "\n".join(lines)


def detect_online_command_violations(checklist: Optional[RemediationChecklist], raw_text: str) -> List[str]:
    """Check generated repair steps for forbidden online commands."""
    if checklist is not None:
        text_to_check = "\n".join(checklist.offline_upgrade_steps + checklist.airgapped_mitigation)
    else:
        text_to_check = raw_text

    hits: List[str] = []
    for label, pattern in ONLINE_COMMAND_PATTERNS:
        if pattern.search(text_to_check):
            hits.append(label)
    return hits


def get_memory_gb() -> Tuple[float, float]:
    """Return (current_rss_gb, peak_rss_gb) for this process."""
    proc = psutil.Process(os.getpid())
    current_rss_gb = proc.memory_info().rss / (1024 ** 3)
    if resource is not None:
        # On Linux ru_maxrss is in KiB
        ru_maxrss_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak_rss_gb = ru_maxrss_kib / (1024 ** 2)
    else:
        peak_rss_gb = current_rss_gb
    return round(current_rss_gb, 4), round(max(current_rss_gb, peak_rss_gb), 4)


def load_llm(model_path: Path, n_threads: int = 8, n_ctx: int = 2048, seed: int = 42):
    """Load GGUF model strictly on CPU (`n_gpu_layers=0`, zero VRAM)."""
    from llama_cpp import Llama

    if not model_path.exists():
        raise FileNotFoundError(
            f"Local GGUF model not found at {model_path}. Download it during setup before running air-gapped triage."
        )

    t0 = time.perf_counter()
    llm = Llama(
        model_path=str(model_path),
        n_gpu_layers=0,
        n_threads=n_threads,
        n_ctx=n_ctx,
        seed=seed,
        verbose=False,
    )
    load_time = time.perf_counter() - t0
    return llm, load_time


def run_sanity_check(llm, model_label: str, load_time: float) -> Dict[str, Any]:
    """Micro-step 3.1: Verify CPU-only model loads cleanly and replies 'OK'."""
    t0 = time.perf_counter()
    ttft: Optional[float] = None
    chunks: List[str] = []

    stream = llm.create_chat_completion(
        messages=[{"role": "user", "content": "Reply with the single word OK and nothing else."}],
        temperature=0.0,
        seed=42,
        max_tokens=16,
        stream=True,
    )
    for part in stream:
        delta = part["choices"][0].get("delta", {}).get("content", "")
        if delta:
            if ttft is None:
                ttft = time.perf_counter() - t0
            chunks.append(delta)

    total_s = time.perf_counter() - t0
    reply = "".join(chunks).strip()
    cur_rss, peak_rss = get_memory_gb()
    result = {
        "model": model_label,
        "load_time_seconds": round(load_time, 3),
        "reply": reply,
        "ttft_seconds": round(ttft if ttft is not None else total_s, 4),
        "total_latency_seconds": round(total_s, 4),
        "current_rss_gb": cur_rss,
        "peak_rss_gb": peak_rss,
    }
    print(json.dumps(result, indent=2))
    return result


def generate_checklist(
    llm,
    risk: Dict[str, Any],
    context_block: str,
    schema: Dict[str, Any],
    max_tokens: int = 512,
) -> Dict[str, Any]:
    """Run one air-gapped GraphRAG checklist generation with streaming telemetry."""
    effective_fixed_version, system_prompt, prompt_variant, order_check = resolve_fix_routing(risk)
    context_tokens = len(llm.tokenize(context_block.encode("utf-8"), add_bos=False))
    system_tokens = len(llm.tokenize(system_prompt.encode("utf-8"), add_bos=False))

    messages = [
        {"role": "system", "content": system_prompt},
        {"role": "user", "content": context_block},
    ]

    t0 = time.perf_counter()
    ttft: Optional[float] = None
    chunks: List[str] = []
    finish_reason: Optional[str] = None

    stream = llm.create_chat_completion(
        messages=messages,
        temperature=0.0,
        seed=42,
        max_tokens=max_tokens,
        response_format={"type": "json_object", "schema": schema},
        stream=True,
    )

    for part in stream:
        choice = part["choices"][0]
        delta = choice.get("delta", {}).get("content", "")
        if delta:
            if ttft is None:
                ttft = time.perf_counter() - t0
            chunks.append(delta)
        if choice.get("finish_reason") is not None:
            finish_reason = choice["finish_reason"]

    total_latency = time.perf_counter() - t0
    if ttft is None:
        ttft = total_latency

    raw_output = "".join(chunks).strip()
    completion_tokens = len(llm.tokenize(raw_output.encode("utf-8"), add_bos=False)) if raw_output else 0
    gen_window = max(total_latency - ttft, 1e-6)
    gen_tps = completion_tokens / gen_window if completion_tokens > 0 else 0.0
    overall_tps = completion_tokens / max(total_latency, 1e-6) if completion_tokens > 0 else 0.0

    checklist_obj: Optional[RemediationChecklist] = None
    schema_valid = False
    schema_error: Optional[str] = None

    try:
        checklist_obj = RemediationChecklist.model_validate_json(raw_output)
        schema_valid = True
    except ValidationError as exc:
        schema_error = str(exc)

    online_violations = detect_online_command_violations(checklist_obj, raw_output)
    cur_rss, peak_rss = get_memory_gb()

    return {
        "rank": risk["rank"],
        "cve_id_expected": risk["cve_id"],
        "package_expected": risk["package"],
        "installed_version_expected": risk["installed_version"],
        "fixed_version_expected": risk["fixed_version"],
        "fixed_version_prompted": effective_fixed_version,
        "prompt_template": prompt_variant,
        "fix_version_order_status": order_check["status"],
        "affected_assets_expected": risk["affected_assets"],
        "context_tokens": context_tokens,
        "system_tokens": system_tokens,
        "completion_tokens": completion_tokens,
        "finish_reason": finish_reason,
        "schema_valid": schema_valid,
        "schema_error": schema_error,
        "online_command_violations": online_violations,
        "ttft_seconds": round(ttft, 4),
        "total_latency_seconds": round(total_latency, 4),
        "gen_tokens_per_second": round(gen_tps, 2),
        "overall_tokens_per_second": round(overall_tps, 2),
        "current_rss_gb": cur_rss,
        "peak_rss_gb": peak_rss,
        "checklist": checklist_obj.model_dump() if checklist_obj is not None else None,
        "raw_output": raw_output,
        "context_block": context_block,
    }


def export_sample_checklists(records: List[Dict[str, Any]], model_key: str, out_dir: Path) -> None:
    """Export human-readable JSON + Markdown checklists for manual audit (Ranks 1, 5, 15)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    target_ranks = {1, 5, 15}
    picked = [r for r in records if r["rank"] in target_ranks]
    if not picked and records:
        picked = records[:3]

    for rec in picked:
        stem = f"{model_key}_rank{rec['rank']:02d}_{rec['cve_id_expected']}"
        json_path = out_dir / f"{stem}.json"
        md_path = out_dir / f"{stem}.md"

        with json_path.open("w", encoding="utf-8") as fh:
            json.dump(rec, fh, indent=2)

        chk = rec.get("checklist") or {}
        md_lines = [
            f"# Remediation Checklist — Rank #{rec['rank']} ({rec['cve_id_expected']})",
            "",
            f"- **Model:** `{rec.get('model_name', model_key)}` (CPU-only, `n_gpu_layers=0`, `n_threads=8`)",
            f"- **Package:** `{chk.get('package', 'N/A')}` (installed `{chk.get('installed_version', 'N/A')}`, fix `{chk.get('fixed_version', 'N/A')}`)",
            f"- **Affected Assets:** {', '.join(chk.get('affected_assets', []))}",
            f"- **Schema Valid:** `{rec['schema_valid']}` | **Context Tokens:** `{rec['context_tokens']}` | **TTFT:** `{rec['ttft_seconds']}s` | **Total:** `{rec['total_latency_seconds']}s` | **Gen Speed:** `{rec['gen_tokens_per_second']} tok/s` | **Peak RSS:** `{rec['peak_rss_gb']} GB`",
            f"- **Online-Command Violations:** `{rec['online_command_violations'] or 'None'}`",
            "",
            "## Operational Impact",
            chk.get("operational_impact", "_No valid checklist generated._"),
            "",
            "## Offline Upgrade Steps",
            *[f"{i}. {s}" for i, s in enumerate(chk.get("offline_upgrade_steps", []), 1)],
            "",
            "## Air-Gapped Mitigations",
            *[f"{i}. {s}" for i, s in enumerate(chk.get("airgapped_mitigation", []), 1)],
            "",
            "## Input 2-Hop Subgraph Context",
            "```text",
            rec.get("context_block", ""),
            "```",
        ]
        with md_path.open("w", encoding="utf-8") as fh:
            fh.write("\n".join(md_lines) + "\n")


def load_completed_keys(output_path: Path) -> set[Tuple[int, str]]:
    done: set[Tuple[int, str]] = set()
    if not output_path.exists():
        return done
    with output_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
                done.add((int(row["rank"]), str(row["cve_id_expected"])))
            except Exception:
                continue
    return done


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Air-gapped CPU llama.cpp GraphRAG remediation checklist generator."
    )
    parser.add_argument(
        "--model",
        choices=list(MODEL_REGISTRY.keys()),
        default="gemma4",
        help="Model key from MODEL_REGISTRY (default: gemma4).",
    )
    parser.add_argument(
        "--model-path",
        type=Path,
        default=None,
        help="Optional explicit path to a local GGUF file.",
    )
    parser.add_argument(
        "--risks-json",
        type=Path,
        default=REPO_ROOT / "outputs" / "prioritized_risks.json",
        help="Path to Step 2 prioritised risks JSON.",
    )
    parser.add_argument(
        "--asset-profiles",
        type=Path,
        default=REPO_ROOT / "data" / "asset_profiles.json",
        help="Path to shop-floor asset profiles JSON.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Output JSONL path (defaults to model-specific file in outputs/).",
    )
    parser.add_argument("--limit", type=int, default=15, help="Number of top risks to process (use 1 for smoke test).")
    parser.add_argument(
        "--ranks",
        type=str,
        default=None,
        help="Optional comma-separated rank numbers to process (e.g. '1,2,3') for parallel batch sharding.",
    )
    parser.add_argument("--n-threads", type=int, default=8, help="CPU threads for llama.cpp (default: 8).")
    parser.add_argument("--n-ctx", type=int, default=DEFAULT_N_CTX, help="Context window tokens (env: LLM_CONTEXT_LEN, default: 2048).")
    parser.add_argument("--max-tokens", type=int, default=512, help="Max completion tokens per checklist.")
    parser.add_argument("--resume", action="store_true", help="Skip already-checkpointed alerts in output JSONL.")
    parser.add_argument("--sanity-check", action="store_true", help="Run Micro-step 3.1 CPU 'Say OK' check only.")
    parser.add_argument(
        "--check-tokens-only",
        action="store_true",
        help="Run Micro-step 3.2 token-count verification for Ranks #1, #5, #15 without generating.",
    )
    parser.add_argument(
        "--export-samples",
        action="store_true",
        help="Export Ranks #1, #5, #15 checklists to outputs/sample_checklists/.",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    cfg = MODEL_REGISTRY[args.model]
    model_path = args.model_path or cfg["path"]
    model_label = cfg["display_name"]
    output_path = args.output or cfg["default_output"]

    llm, load_time = load_llm(model_path, n_threads=args.n_threads, n_ctx=args.n_ctx, seed=42)
    print(f"[INFO] Loaded {model_label} on CPU in {load_time:.2f}s (n_gpu_layers=0, n_threads={args.n_threads}, n_ctx={args.n_ctx})")

    if args.sanity_check:
        run_sanity_check(llm, model_label, load_time)
        return 0

    asset_map = load_asset_profiles(args.asset_profiles)
    risks = load_top_risks(args.risks_json, limit=args.limit)
    if args.ranks:
        wanted = {int(x.strip()) for x in args.ranks.split(",") if x.strip()}
        risks = [r for r in risks if int(r["rank"]) in wanted]

    if args.check_tokens_only:
        all_risks = load_top_risks(args.risks_json, limit=15)
        for r in all_risks:
            ctx = serialize_2hop_subgraph(r, asset_map, max_paths=DEFAULT_MAX_CONTEXT_ASSETS)
            toks = len(llm.tokenize(ctx.encode("utf-8"), add_bos=False))
            flag = "OK" if toks < 500 else "EXCEEDS_500"
            if r["rank"] in {1, 5, 15}:
                print(f"--- Rank #{r['rank']} ({r['package']} / {r['cve_id']}) : {toks} tokens [{flag}] ---")
                print(ctx)
            else:
                print(f"Rank #{r['rank']:02d} ({r['package']} / {r['cve_id']}): {toks} tokens [{flag}]")
        return 0

    schema = RemediationChecklist.model_json_schema()
    output_path.parent.mkdir(parents=True, exist_ok=True)

    completed = load_completed_keys(output_path) if args.resume else set()
    mode = "a" if args.resume else "w"
    records: List[Dict[str, Any]] = []

    if args.resume and output_path.exists():
        with output_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    records.append(json.loads(line))

    with output_path.open(mode, encoding="utf-8") as out_fh:
        for risk in risks:
            key = (int(risk["rank"]), str(risk["cve_id"]))
            if key in completed:
                print(f"[SKIP] Rank #{risk['rank']:02d} {risk['cve_id']} already checkpointed.")
                continue

            ctx = serialize_2hop_subgraph(risk, asset_map, max_paths=DEFAULT_MAX_CONTEXT_ASSETS)
            rec = generate_checklist(llm, risk, ctx, schema, max_tokens=args.max_tokens)
            rec["model_key"] = args.model
            rec["model_name"] = model_label
            rec["load_time_seconds"] = round(load_time, 3)

            if rec["context_tokens"] >= 500:
                print(f"[WARN] Rank #{risk['rank']} context is {rec['context_tokens']} tokens (>= 500)!")

            out_fh.write(json.dumps(rec) + "\n")
            out_fh.flush()
            records.append(rec)

            status = "VALID" if rec["schema_valid"] else "INVALID"
            viol = len(rec["online_command_violations"])
            print(
                f"[Rank #{rec['rank']:02d}] {rec['cve_id_expected']} ({rec['package_expected']}) | "
                f"{status} | ctx={rec['context_tokens']}t | out={rec['completion_tokens']}t | "
                f"TTFT={rec['ttft_seconds']:.2f}s | total={rec['total_latency_seconds']:.2f}s | "
                f"{rec['gen_tokens_per_second']:.1f} tok/s | peak_RSS={rec['peak_rss_gb']:.2f}GB | "
                f"online_viol={viol}"
            )

    if args.export_samples:
        export_sample_checklists(records, args.model, REPO_ROOT / "outputs" / "sample_checklists")

    # Print crisp summary
    n = len(records)
    if n > 0:
        valid_n = sum(1 for r in records if r["schema_valid"])
        viol_n = sum(1 for r in records if r["online_command_violations"])
        latencies = sorted(r["total_latency_seconds"] for r in records)
        ttfts = sorted(r["ttft_seconds"] for r in records)
        tps_vals = [r["gen_tokens_per_second"] for r in records]
        peak_ram = max(r["peak_rss_gb"] for r in records)
        max_ctx = max(r["context_tokens"] for r in records)

        p50_lat = latencies[n // 2]
        p95_lat = latencies[min(n - 1, int(0.95 * (n - 1)))]
        mean_lat = sum(latencies) / n
        mean_ttft = sum(ttfts) / n
        mean_tps = sum(tps_vals) / n

        summary = {
            "model_key": args.model,
            "model_name": model_label,
            "count": n,
            "schema_valid_count": valid_n,
            "schema_validity_pct": round(100.0 * valid_n / n, 2),
            "online_command_violation_count": viol_n,
            "max_context_tokens": max_ctx,
            "mean_ttft_seconds": round(mean_ttft, 3),
            "mean_latency_seconds": round(mean_lat, 3),
            "p50_latency_seconds": round(p50_lat, 3),
            "p95_latency_seconds": round(p95_lat, 3),
            "mean_gen_tokens_per_second": round(mean_tps, 2),
            "peak_rss_gb": round(peak_ram, 3),
            "output_file": str(output_path),
        }
        print("\n=== STEP 3 SUMMARY ===")
        print(json.dumps(summary, indent=2))

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
