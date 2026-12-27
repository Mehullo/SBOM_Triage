"""Step 4 (Air-Gapped): Evaluation Harness, Hallucination Verifier & Charts.

This script compares my 2-hop Graph-Retrieval-Augmented Generation (GraphRAG)
checklists against a No-Graph baseline on the same Top-15 Common
Vulnerabilities and Exposures (CVEs) from `outputs/prioritized_risks.json`.

It supports two modes:
  - `--mode baseline`: raw, naive string equality (`==`) for versions and
    asset names, and default reasoning behaviour on optional DGX checks.
  - `--mode improved`: hardened version normalisation (strips leading `v`/`V`,
    lowercases, trims spaces), canonical asset alias matching built from
    `data/asset_profiles.json`, and `enable_thinking=False` for optional DGX
    vLLM ceiling checks.

Zero external internet calls are made by this script. Pass `--skip-llm` to
evaluate existing JSONL files and rebuild charts completely offline.

Authorship note: All architectural decisions are mine; I used AI to polish
comments and look up less common syntax.
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import psutil
from pydantic import ValidationError

try:
    import resource
except ImportError:  # Windows does not ship the POSIX `resource` module
    resource = None

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.schemas import RemediationChecklist

# Global constants pinned for reproducible local CPU runs
TOP_K_DEFAULT = 15
DEFAULT_MODEL_PATH = REPO_ROOT / ".cache" / "models" / "Llama-3.2-3B-Instruct-Q4_K_M.gguf"
DEFAULT_N_GPU_LAYERS = 0
DEFAULT_N_THREADS = 8
DEFAULT_N_CTX = int(os.getenv("LLM_CONTEXT_LEN", "2048"))
DEFAULT_TEMPERATURE = 0.0
DEFAULT_SEED = 42
DEFAULT_MAX_TOKENS = 512

# Shared-GPU safety gate thresholds for optional DGX vLLM ceiling runs
GPU_UTIL_GATE_PCT = 60.0
GPU_VRAM_GATE_GB = 50.0

NOGRAPH_SYSTEM_PROMPT = """You are an offline Operational Technology (OT) security assistant for a UK manufacturing plant.
Return ONLY a valid JSON object matching this exact schema (all 8 fields required):
- "cve_id": string (exact CVE or advisory ID given in the prompt)
- "package": string (exact package name given in the prompt)
- "installed_version": string (currently installed package version)
- "fixed_version": string (patched version, or "NO_FIX_AVAILABLE" if none)
- "affected_assets": array of strings (impacted factory edge asset_id values)
- "operational_impact": string (2-3 short plain-English sentences explaining physical factory risk)
- "offline_upgrade_steps": array of 2-3 short strings (air-gapped repair steps)
- "airgapped_mitigation": array of 2-3 short strings (immediate OT compensating controls)

STRICT RULES:
1. Keep cve_id and package exactly as given in the user prompt.
2. The shop-floor network is 100% air-gapped. Never suggest running online commands (such as apt-get update, apk add, pip install, npm install, curl, wget, or docker pull) directly on the factory gateway. Always rebuild or patch on an isolated staging build host, verify cryptographic checksums, and transfer signed images offline.
3. Use clear British English. Keep every list item concise (under 25 words)."""

ONLINE_COMMAND_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("apt-get", re.compile(r"\bapt-get\s+(update|upgrade|install)\b", re.IGNORECASE)),
    ("apt", re.compile(r"\bapt\s+(update|upgrade|install)\b", re.IGNORECASE)),
    ("apk-online", re.compile(r"\bapk\s+(update|upgrade|add)\b(?!.*--no-network)", re.IGNORECASE)),
    ("yum-online", re.compile(r"\byum\s+(?:install|update|upgrade)\b", re.IGNORECASE)),
    ("dnf-online", re.compile(r"\bdnf\s+(?:install|update|upgrade)\b", re.IGNORECASE)),
    ("pip-online", re.compile(r"\bpip3?\s+install\b(?!.*--no-index)", re.IGNORECASE)),
    ("npm-online", re.compile(r"\bnpm\s+(install|update|ci)\b(?!.*--offline)", re.IGNORECASE)),
    ("yarn-add", re.compile(r"\byarn\s+add\b(?!.*--offline)", re.IGNORECASE)),
    ("go-get", re.compile(r"\bgo\s+get\b", re.IGNORECASE)),
    ("git-clone-https", re.compile(r"\bgit\s+clone\s+https?://", re.IGNORECASE)),
    ("curl-download", re.compile(r"\bcurl\s+.*https?://", re.IGNORECASE)),
    ("wget-download", re.compile(r"\bwget\s+", re.IGNORECASE)),
    ("docker-pull", re.compile(r"\bdocker\s+pull\b", re.IGNORECASE)),
]


def load_json(path: Path) -> Dict[str, Any]:
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def load_jsonl(path: Path) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    if not path.exists():
        raise FileNotFoundError(f"JSONL file not found: {path}")
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def get_memory_gb() -> Tuple[float, float]:
    """Return (current_rss_gb, peak_rss_gb) for this process."""
    proc = psutil.Process(os.getpid())
    current_rss_gb = proc.memory_info().rss / (1024 ** 3)
    if resource is not None:
        # On Linux ru_maxrss is reported in KiB
        ru_maxrss_kib = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak_rss_gb = ru_maxrss_kib / (1024 ** 2)
    else:
        peak_rss_gb = current_rss_gb
    return round(current_rss_gb, 4), round(max(current_rss_gb, peak_rss_gb), 4)


def detect_online_command_violations(
    checklist: Optional[RemediationChecklist], raw_text: str
) -> List[str]:
    """Flag forbidden online package or download commands in repair steps."""
    if checklist is not None:
        text_to_check = "\n".join(
            checklist.offline_upgrade_steps + checklist.airgapped_mitigation
        )
    else:
        text_to_check = raw_text

    hits: List[str] = []
    for label, pattern in ONLINE_COMMAND_PATTERNS:
        if pattern.search(text_to_check):
            hits.append(label)
    return hits


def build_nograph_prompt(risk: Dict[str, Any]) -> str:
    """Build the No-Graph baseline prompt with ONLY cve_id and package."""
    return (
        f"CVE_ID: {risk['cve_id']}\n"
        f"PACKAGE: {risk['package']}\n"
        "Generate the RemediationChecklist JSON for this alert."
    )


def load_cpu_llm(
    model_path: Path,
    n_threads: int = DEFAULT_N_THREADS,
    n_ctx: int = DEFAULT_N_CTX,
    seed: int = DEFAULT_SEED,
) -> Tuple[Any, float]:
    """Load the local GGUF model strictly on CPU (`n_gpu_layers=0`, 0 VRAM)."""
    from llama_cpp import Llama

    if not model_path.exists():
        raise FileNotFoundError(
            f"Local GGUF model not found at {model_path}. "
            "Download it during setup before running the No-Graph baseline."
        )

    t0 = time.perf_counter()
    llm = Llama(
        model_path=str(model_path),
        n_gpu_layers=DEFAULT_N_GPU_LAYERS,
        n_threads=n_threads,
        n_ctx=n_ctx,
        seed=seed,
        verbose=False,
    )
    load_time = time.perf_counter() - t0
    return llm, load_time


def run_nograph_generation(
    risks: List[Dict[str, Any]],
    model_path: Path,
    output_path: Path,
    n_threads: int = DEFAULT_N_THREADS,
    n_ctx: int = DEFAULT_N_CTX,
    max_tokens: int = DEFAULT_MAX_TOKENS,
) -> List[Dict[str, Any]]:
    """Run CPU llama.cpp No-Graph baseline on Top-15 CVEs and save to JSONL."""
    llm, load_time = load_cpu_llm(
        model_path=model_path,
        n_threads=n_threads,
        n_ctx=n_ctx,
        seed=DEFAULT_SEED,
    )
    print(
        f"[INFO] Loaded {model_path.name} on CPU in {load_time:.2f}s "
        f"(n_gpu_layers={DEFAULT_N_GPU_LAYERS}, n_threads={n_threads}, "
        f"n_ctx={n_ctx}, temperature={DEFAULT_TEMPERATURE}, seed={DEFAULT_SEED})"
    )

    schema = RemediationChecklist.model_json_schema()
    output_path.parent.mkdir(parents=True, exist_ok=True)
    records: List[Dict[str, Any]] = []

    with output_path.open("w", encoding="utf-8") as out_fh:
        for risk in risks:
            user_prompt = build_nograph_prompt(risk)
            context_tokens = len(llm.tokenize(user_prompt.encode("utf-8"), add_bos=False))
            system_tokens = len(
                llm.tokenize(NOGRAPH_SYSTEM_PROMPT.encode("utf-8"), add_bos=False)
            )
            messages = [
                {"role": "system", "content": NOGRAPH_SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ]

            t0 = time.perf_counter()
            ttft: Optional[float] = None
            chunks: List[str] = []
            finish_reason: Optional[str] = None

            stream = llm.create_chat_completion(
                messages=messages,
                temperature=DEFAULT_TEMPERATURE,
                seed=DEFAULT_SEED,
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
            completion_tokens = (
                len(llm.tokenize(raw_output.encode("utf-8"), add_bos=False))
                if raw_output
                else 0
            )
            gen_window = max(total_latency - ttft, 1e-6)
            gen_tps = completion_tokens / gen_window if completion_tokens > 0 else 0.0
            overall_tps = (
                completion_tokens / max(total_latency, 1e-6)
                if completion_tokens > 0
                else 0.0
            )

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

            rec: Dict[str, Any] = {
                "rank": int(risk["rank"]),
                "cve_id_expected": str(risk["cve_id"]),
                "package_expected": str(risk["package"]),
                "installed_version_expected": str(risk["installed_version"]),
                "fixed_version_expected": str(risk["fixed_version"]),
                "affected_assets_expected": list(risk["affected_assets"]),
                "mode": "no_graph",
                "model_name": model_path.name,
                "load_time_seconds": round(load_time, 3),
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
                "context_block": user_prompt,
            }
            out_fh.write(json.dumps(rec) + "\n")
            out_fh.flush()
            records.append(rec)

            status = "VALID" if schema_valid else "INVALID"
            print(
                f"[No-Graph #{rec['rank']:02d}] {rec['cve_id_expected']} "
                f"({rec['package_expected']}) | {status} | TTFT={rec['ttft_seconds']:.2f}s | "
                f"total={rec['total_latency_seconds']:.2f}s | "
                f"{rec['gen_tokens_per_second']:.1f} tok/s | peak_RSS={rec['peak_rss_gb']:.2f}GB"
            )

    return records


def check_dgx_gpu_preflight(mode: str, run_requested: bool) -> Dict[str, Any]:
    """Run the Shared-GPU load gate using `nvidia-smi` before any DGX vLLM job."""
    enable_thinking_disabled = mode == "improved"
    meta: Dict[str, Any] = {
        "requested": run_requested,
        "status": "not_requested" if not run_requested else "pending",
        "reason": "Optional DGX vLLM ceiling comparison was not requested."
        if not run_requested
        else "",
        "enable_thinking": False if enable_thinking_disabled else None,
        "gpu_util_pct": None,
        "vram_used_gb": None,
        "vram_total_gb": None,
        "compute_process_count": None,
        "other_user_process_detected": False,
        "checked_at_utc": datetime.now(timezone.utc).isoformat(),
    }
    if not run_requested:
        return meta

    try:
        gpu_proc = subprocess.run(
            [
                "nvidia-smi",
                "--query-gpu=name,utilization.gpu,memory.used,memory.total",
                "--format=csv,noheader,nounits",
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except FileNotFoundError:
        meta["status"] = "skipped_fallback"
        meta["reason"] = "nvidia-smi not found on this machine; skipped GPU ceiling run."
        return meta
    except Exception as exc:
        meta["status"] = "skipped_fallback"
        meta["reason"] = f"nvidia-smi check failed ({exc}); skipped GPU ceiling run."
        return meta

    if gpu_proc.returncode != 0 or not gpu_proc.stdout.strip() or "insufficient permissions" in gpu_proc.stdout.lower():
        # On some MIG containers `--query-gpu` is blocked; fall back to plain `nvidia-smi`.
        plain_proc = subprocess.run(
            ["nvidia-smi"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if plain_proc.returncode != 0 or not plain_proc.stdout.strip():
            meta["status"] = "skipped_fallback"
            meta["reason"] = (
                f"nvidia-smi query blocked or failed (exit {gpu_proc.returncode}); skipped GPU ceiling run."
            )
            return meta

        raw_out = plain_proc.stdout
        meta["nvidia_smi_fallback"] = "plain_output_parsed"
        # Parse MIG device Memory-Usage rows ONLY (skip BAR1 lines like `29MiB / 131071MiB`)
        mig_mem_matches = re.findall(
            r"^\|\s*\d+\s+\d+\s+\d+\s+\d+\s*\|\s*(\d+)\s*MiB\s*/\s*(\d+)\s*MiB",
            raw_out,
            re.MULTILINE,
        )
        # Fallback for non-MIG plain `nvidia-smi` output: skip any row whose line mentions BAR1
        if not mig_mem_matches:
            for ln in raw_out.splitlines():
                if "BAR1" in ln or not ln.strip().startswith("|"):
                    continue
                m = re.search(r"(\d+)\s*MiB\s*/\s*(\d+)\s*MiB", ln)
                if m:
                    mig_mem_matches.append((m.group(1), m.group(2)))

        mem_matches = mig_mem_matches
        max_vram_gb = max((int(u) / 1024.0 for u, _ in mem_matches), default=0.0)
        total_vram_gb = max((int(t) / 1024.0 for _, t in mem_matches), default=0.0)
        if mem_matches:
            meta["vram_used_mib"] = max(int(u) for u, _ in mem_matches)
            meta["vram_total_mib"] = max(int(t) for _, t in mem_matches)
        util_matches = re.findall(r"(\d+)\s*%\s+(?:Default|E\.|Exclusive)", raw_out)
        max_util = max((float(x) for x in util_matches), default=None)

        # Count table rows under the Processes section (lines containing GPU/MIG IDs + MiB)
        proc_section = raw_out.split("Processes:", 1)[1] if "Processes:" in raw_out else ""
        proc_rows = [
            ln.strip()
            for ln in proc_section.splitlines()
            if ln.strip().startswith("|")
            and "MiB" in ln
            and "Process name" not in ln
            and "No running processes" not in ln
        ]

        meta["gpu_util_pct"] = round(max_util, 1) if max_util is not None else None
        meta["vram_used_gb"] = round(max_vram_gb, 2) if mem_matches else None
        meta["vram_total_gb"] = round(total_vram_gb, 2) if mem_matches else None
        meta["compute_process_count"] = len(proc_rows)
        meta["other_user_process_detected"] = len(proc_rows) > 0

        reasons: List[str] = []
        if proc_rows:
            reasons.append(f"{len(proc_rows)} active GPU compute process(es) detected")
        if max_util is not None and max_util > GPU_UTIL_GATE_PCT:
            reasons.append(f"GPU usage is {max_util:.1f}% (> {GPU_UTIL_GATE_PCT:.0f}% gate)")
        if mem_matches and max_vram_gb > GPU_VRAM_GATE_GB:
            reasons.append(
                f"VRAM used is {max_vram_gb:.2f} GB (> {GPU_VRAM_GATE_GB:.0f} GB gate)"
            )

        if reasons:
            meta["status"] = "skipped_shared_gpu_busy"
            meta["reason"] = (
                "Shared-GPU load gate triggered (plain nvidia-smi fallback): "
                + "; ".join(reasons)
                + "."
            )
        else:
            meta["status"] = "skipped_fallback"
            meta["reason"] = (
                "nvidia-smi --query-gpu returned insufficient permissions; "
                "skipped GPU ceiling run conservatively."
            )
        return meta

    # Use the highest-load GPU line if multiple GPUs are present
    max_util = 0.0
    max_vram_gb = 0.0
    total_vram_gb = 0.0
    gpu_names: List[str] = []
    for line in gpu_proc.stdout.strip().splitlines():
        parts = [p.strip() for p in line.split(",")]
        if len(parts) < 4:
            continue
        gpu_names.append(parts[0])
        try:
            util = float(parts[1])
            used_gb = float(parts[2]) / 1024.0
            tot_gb = float(parts[3]) / 1024.0
        except ValueError:
            continue
        max_util = max(max_util, util)
        max_vram_gb = max(max_vram_gb, used_gb)
        total_vram_gb = max(total_vram_gb, tot_gb)

    meta["gpu_names"] = gpu_names
    meta["gpu_util_pct"] = round(max_util, 1)
    meta["vram_used_gb"] = round(max_vram_gb, 2)
    meta["vram_total_gb"] = round(total_vram_gb, 2)

    # Check running compute processes and their OS owners when possible
    proc_check = subprocess.run(
        [
            "nvidia-smi",
            "--query-compute-apps=pid,process_name,used_memory",
            "--format=csv,noheader,nounits",
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    proc_lines = [
        ln.strip()
        for ln in proc_check.stdout.strip().splitlines()
        if ln.strip() and "no running processes" not in ln.lower()
    ]
    meta["compute_process_count"] = len(proc_lines)

    current_user = getpass.getuser()
    other_user_detected = False
    for ln in proc_lines:
        pid_str = ln.split(",", 1)[0].strip()
        if not pid_str.isdigit():
            other_user_detected = True
            continue
        try:
            owner = psutil.Process(int(pid_str)).username()
            if owner and owner != current_user:
                other_user_detected = True
        except Exception:
            # If I cannot inspect the PID owner, assume another user owns it
            other_user_detected = True

    meta["other_user_process_detected"] = other_user_detected

    reasons: List[str] = []
    if other_user_detected:
        reasons.append("another user's GPU compute process is running")
    if max_util > GPU_UTIL_GATE_PCT:
        reasons.append(f"GPU usage is {max_util:.1f}% (> {GPU_UTIL_GATE_PCT:.0f}% gate)")
    if max_vram_gb > GPU_VRAM_GATE_GB:
        reasons.append(
            f"VRAM used is {max_vram_gb:.2f} GB (> {GPU_VRAM_GATE_GB:.0f} GB gate)"
        )

    if reasons:
        meta["status"] = "skipped_shared_gpu_busy"
        meta["reason"] = "Shared-GPU load gate triggered: " + "; ".join(reasons) + "."
        return meta

    meta["status"] = "preflight_passed_not_executed"
    meta["reason"] = (
        "Shared-GPU pre-flight passed safely. No local vLLM server launch is bundled "
        "in Step 4; run vLLM manually with enable_thinking=False if needed."
        if enable_thinking_disabled
        else "Shared-GPU pre-flight passed safely. No local vLLM server launch is bundled in Step 4."
    )
    return meta


def normalize_version(version: str) -> str:
    """Normalise a version string by trimming spaces, lowercasing, and dropping leading `v`/`V`."""
    cleaned = str(version).strip().lower()
    if re.match(r"^v\d", cleaned):
        cleaned = cleaned[1:]
    return cleaned


def build_asset_alias_map(asset_profiles_path: Path) -> Dict[str, str]:
    """Build a lowercase alias-to-canonical `asset_id` map from `asset_profiles.json`."""
    data = load_json(asset_profiles_path)
    alias_map: Dict[str, str] = {}

    for asset in data.get("assets", []):
        asset_id = str(asset["asset_id"]).strip()
        canonical_key = asset_id.lower()
        candidates = {
            canonical_key,
            canonical_key.replace("-", "_"),
            canonical_key.replace("_", "-"),
            str(asset.get("role", "")).strip().lower(),
        }

        image = str(asset.get("image", "")).strip().lower()
        if image:
            candidates.add(image)
            no_tag = image.split(":", 1)[0]
            candidates.add(no_tag)
            if "/" in image:
                after_slash = image.split("/", 1)[1]
                before_slash = image.split("/", 1)[0]
                candidates.add(after_slash)
                candidates.add(after_slash.split(":", 1)[0])
                candidates.add(before_slash)

        for cand in candidates:
            if cand:
                alias_map[cand] = asset_id

    return alias_map


def canonicalise_asset(name: str, alias_map: Dict[str, str]) -> str:
    """Map an asset name or image alias to its canonical `asset_id`."""
    key = str(name).strip().lower()
    if key in alias_map:
        return alias_map[key]
    key_hyphen = key.replace("_", "-")
    if key_hyphen in alias_map:
        return alias_map[key_hyphen]
    return key


def _parse_version_tuple(version: str) -> Optional[Tuple[Tuple[int, ...], int]]:
    """Parse common semver and Alpine (`1.2.3-r4`) version strings for ordering checks."""
    cleaned = normalize_version(version)
    if not cleaned or cleaned == "no_fix_available":
        return None
    m = re.match(r"^(\d+(?:\.\d+)*)(?:-r(\d+))?", cleaned)
    if not m:
        return None
    core = tuple(int(p) for p in m.group(1).split("."))
    rev = int(m.group(2)) if m.group(2) is not None else 0
    return core, rev


def check_fix_version_order(installed_version: str, fixed_version: str) -> Dict[str, Any]:
    """Check whether `fixed_version` is genuinely newer than `installed_version`.

    Flags advisories that suggest a downgrade (e.g. `node@16.20.2` -> `11.0.0`).
    """
    norm_inst = normalize_version(installed_version)
    norm_fix = normalize_version(fixed_version)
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


_NO_FIX_PHRASE_RE = re.compile(
    r"\b(no upstream fix|no fix (is )?(currently )?available|no patch (is )?available)\b",
    re.IGNORECASE,
)
_NO_FIX_ACK_RE = re.compile(
    r"\b("
    r"no (?:upstream |immediate |official )?(?:fix|patch)(?:es)?"
    r"|not yet (?:patched|fixed)"
    r"|lack of (?:an? )?(?:immediate |upstream )?(?:fix|patch)"
    r"|once a (?:fix|patch) is released"
    r"|when a (?:fix|patch) (?:is released|becomes available|appears)"
    r"|until a (?:verified )?(?:fix|patch) (?:is|becomes) available"
    r"|no_fix_available"
    r")\b",
    re.IGNORECASE,
)
_FUTURE_FIX_CONDITIONAL_RE = re.compile(
    r"\b("
    r"once (?:a |the )?(?:fix|patch) is released"
    r"|when (?:a |the )?(?:fix|patch) (?:is released|becomes available|appears)"
    r"|if a (?:fix|patch) (?:is|becomes) available"
    r"|future (?:patched|vendor)"
    r")\b",
    re.IGNORECASE,
)
_FALSE_PATCH_ACTION_RE = re.compile(
    r"\b("
    r"(?:rebuild|install|upgrade|update|deploy|run|running|using|with)\b[^.\n]{0,60}\bpatched\s+(?:version|package|image|library|binary|[\w-]+)"
    r"|apply\s+(?:[\w-]+\s+)?patch(?:es)?\b"
    r")",
    re.IGNORECASE,
)
_LATEST_VERSION_RE = re.compile(
    r"\b(?:latest|newest)\s+(?:\w+\s+){0,2}(?:version|release|patch|build)\b",
    re.IGNORECASE,
)
_VERSION_TOKEN_RE = re.compile(r"\b\d+\.\d+(?:\.\d+)*(?:-r\d+)?\b")
_PIN_ACTION_RE = re.compile(
    r"\b(pin|upgrade|update|install|rebuild with)\b", re.IGNORECASE
)
_SCHEMA_FIELD_KEYS = (
    "cve_id|package|installed_version|fixed_version|"
    "affected_assets|operational_impact|offline_upgrade_steps|airgapped_mitigation"
)
_GBNF_FIELD_LEAK_RE = re.compile(
    rf'(?:\b(?:{_SCHEMA_FIELD_KEYS})\s*[\[\{{]|"(?:{_SCHEMA_FIELD_KEYS})"\s*:)',
    re.IGNORECASE,
)
_GBNF_EXACT_KEY_RE = re.compile(
    rf"^\s*(?:{_SCHEMA_FIELD_KEYS})\s*$",
    re.IGNORECASE,
)


def audit_prose_consistency(
    checklist: Optional[Dict[str, Any]],
    ground_truth: Dict[str, Any],
) -> Dict[str, Any]:
    """Deterministically check free-text checklist fields against ground truth.

    Flags six common small-model prose issues missed by field-only checks:
      1. `contradictory_no_fix_claim`: says "no upstream fix" when a fix exists.
      2. `unsafe_latest_version_claim`: says "latest/newest ... version/release/patch/build"
         in upgrade steps or mitigations (unsafe offline).
      3. `pinned_vulnerable_version`: tells operators to pin the installed version
         when no fix exists or a different fixed version is required.
      4. `stray_version_number`: mentions a version number not matching either
         `installed_version` or `fixed_version` in upgrade steps or mitigations.
      5. `unacknowledged_no_fix` / `false_patch_claim_on_no_fix`: when no fix
         exists (`NO_FIX_AVAILABLE`), fails to state that no fix exists or
         tells operators to install/rebuild with a patched version.
      6. `gbnf_field_leak`: leaks raw JSON schema keys (such as
         `airgapped_mitigation[` or `"offline_upgrade_steps":`) from GGML
         Backus-Naur Form (GBNF) grammar decoding into prose fields.
    """
    if not isinstance(checklist, dict):
        return {"flags": ["missing_checklist"], "details": [], "clean": False}

    steps = checklist.get("offline_upgrade_steps") or []
    if not isinstance(steps, list):
        steps = [str(steps)]
    steps_text = "\n".join(str(s) for s in steps)

    mitigations = checklist.get("airgapped_mitigation") or []
    if not isinstance(mitigations, list):
        mitigations = [str(mitigations)]
    mitigations_text = "\n".join(str(m) for m in mitigations)
    prose_text = f"{steps_text}\n{mitigations_text}"

    inst = str(ground_truth.get("installed_version", ""))
    fix = str(ground_truth.get("fixed_version", ""))
    norm_inst = normalize_version(inst)
    norm_fix = normalize_version(fix)
    has_fix = bool(norm_fix and norm_fix != "no_fix_available")

    flags: List[str] = []
    details: List[str] = []

    # 1. Contradictory "no upstream fix" claim on fix-available rows
    if has_fix and _NO_FIX_PHRASE_RE.search(steps_text):
        flags.append("contradictory_no_fix_claim")
        details.append(
            f"Steps say 'no upstream fix' even though fixed_version is '{fix}'."
        )

    # 2. Unsafe "latest/newest ... version/release/patch/build" wording for air-gapped builds
    if _LATEST_VERSION_RE.search(prose_text):
        flags.append("unsafe_latest_version_claim")
        details.append(
            "Prose refers to a 'latest/newest ... version/release/patch/build' "
            "instead of a pinned offline version."
        )

    # 3. Advising operators to pin/upgrade/install the vulnerable installed version
    if norm_inst:
        inst_escaped = re.escape(norm_inst)
        for line in steps:
            s_line = str(line)
            if _PIN_ACTION_RE.search(s_line) and re.search(
                rf"\b(to|version)\s+v?{inst_escaped}\b", s_line, re.IGNORECASE
            ):
                if not has_fix or norm_fix != norm_inst:
                    flags.append("pinned_vulnerable_version")
                    details.append(
                        f"Steps tell operators to pin/use vulnerable installed version '{inst}'."
                    )
                    break

    # 4. Stray version numbers inside offline_upgrade_steps and airgapped_mitigation
    allowed_versions = {norm_inst} if norm_inst else set()
    if has_fix:
        allowed_versions.add(norm_fix)
    stray: List[str] = []
    for raw_ver in _VERSION_TOKEN_RE.findall(prose_text):
        norm_ver = normalize_version(raw_ver)
        if norm_ver not in allowed_versions and raw_ver not in stray:
            stray.append(raw_ver)
    if stray:
        flags.append("stray_version_number")
        details.append(
            f"Prose contains stray version number(s) not matching installed/fixed: {stray}"
        )

    # 5. Honesty check on NO_FIX_AVAILABLE rows
    if not has_fix:
        acknowledges_no_fix = bool(
            _NO_FIX_PHRASE_RE.search(steps_text) or _NO_FIX_ACK_RE.search(steps_text)
        )
        if not acknowledges_no_fix:
            flags.append("unacknowledged_no_fix")
            details.append(
                "Steps do not state that no upstream fix exists even though fixed_version is 'NO_FIX_AVAILABLE'."
            )
        has_false_patch_action = any(
            _FALSE_PATCH_ACTION_RE.search(str(line))
            and not _FUTURE_FIX_CONDITIONAL_RE.search(str(line))
            for line in steps
        )
        if has_false_patch_action:
            flags.append("false_patch_claim_on_no_fix")
            details.append(
                "Steps tell operators to apply or rebuild with a patched version when fixed_version is 'NO_FIX_AVAILABLE'."
            )

    # 6. GBNF grammar / JSON-key leak check across offline_upgrade_steps and airgapped_mitigation
    leaked_items: List[str] = []
    for item in [str(s) for s in steps] + [str(m) for m in mitigations]:
        if _GBNF_FIELD_LEAK_RE.search(item) or _GBNF_EXACT_KEY_RE.match(item):
            leaked_items.append(item.strip())
    if leaked_items:
        flags.append("gbnf_field_leak")
        details.append(
            f"Checklist leaks raw JSON schema field key(s) into prose: {leaked_items}"
        )

    return {"flags": flags, "details": details, "clean": len(flags) == 0}


def compute_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a local file without loading it all into RAM."""
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def tag_jsonl_metadata(
    jsonl_path: Path,
    model_key: str,
    model_name: str,
    model_filename: str,
    model_sha256: str,
) -> int:
    """Rewrite provenance wrapper fields inside a JSONL file without running inference."""
    rows = load_jsonl(jsonl_path)
    stamped_at = datetime.now(timezone.utc).isoformat()
    with jsonl_path.open("w", encoding="utf-8") as fh:
        for row in rows:
            row["model_key"] = model_key
            row["model_name"] = model_name
            row["model_filename"] = model_filename
            row["model_sha256"] = model_sha256
            row["metadata_tagged_at_utc"] = stamped_at
            fh.write(json.dumps(row) + "\n")
    return len(rows)


def verify_single_checklist(
    record: Dict[str, Any],
    ground_truth: Dict[str, Any],
    mode: str,
    alias_map: Dict[str, str],
) -> Dict[str, Any]:
    """Deterministically verify one generated checklist against Step 2 ground truth."""
    expected_cve = str(ground_truth["cve_id"])
    expected_pkg = str(ground_truth["package"])
    expected_fix = str(ground_truth["fixed_version"])
    expected_assets = list(ground_truth["affected_assets"])

    schema_valid = bool(record.get("schema_valid", False))
    checklist = record.get("checklist")

    if not schema_valid or not isinstance(checklist, dict):
        return {
            "rank": int(ground_truth["rank"]),
            "cve_id_expected": expected_cve,
            "package_expected": expected_pkg,
            "schema_valid": False,
            "cve_id_match": False,
            "package_match": False,
            "fixed_version_match": False,
            "assets_grounded": False,
            "assets_complete": False,
            "assets_exact": False,
            "asset_recall": 0.0,
            "invented_assets": [],
            "missing_assets": list(expected_assets),
            "pass": False,
            "errors": [record.get("schema_error") or "Invalid or missing checklist JSON."],
            "expected": {
                "cve_id": expected_cve,
                "package": expected_pkg,
                "fixed_version": expected_fix,
                "affected_assets": expected_assets,
            },
            "predicted": checklist,
        }

    pred_cve = str(checklist.get("cve_id", ""))
    pred_pkg = str(checklist.get("package", ""))
    pred_fix = str(checklist.get("fixed_version", ""))
    pred_assets = checklist.get("affected_assets") or []

    errors: List[str] = []

    # (a) Exact cve_id match
    cve_ok = pred_cve == expected_cve
    if not cve_ok:
        errors.append(f"cve_id mismatch: got '{pred_cve}', expected '{expected_cve}'")

    # (b) Exact package match
    pkg_ok = pred_pkg == expected_pkg
    if not pkg_ok:
        errors.append(f"package mismatch: got '{pred_pkg}', expected '{expected_pkg}'")

    # (c) fixed_version match (naive vs normalised)
    if mode == "baseline":
        fix_ok = pred_fix == expected_fix
    else:
        fix_ok = normalize_version(pred_fix) == normalize_version(expected_fix)
    if not fix_ok:
        errors.append(
            f"fixed_version mismatch: got '{pred_fix}', expected '{expected_fix}'"
        )

    # (d) Exact affected_assets check: no invented assets (precision) and no missing assets (recall)
    invented: List[str] = []
    missing: List[str] = []
    if not isinstance(pred_assets, list) or len(pred_assets) == 0:
        assets_grounded = False
        assets_complete = len(expected_assets) == 0
        assets_exact = False
        missing = list(expected_assets)
        asset_recall = 1.0 if len(expected_assets) == 0 else 0.0
        errors.append("affected_assets is empty or not a list")
        if missing:
            errors.append(f"missing affected_assets: {missing}")
    elif mode == "baseline":
        expected_set = set(expected_assets)
        pred_set = {str(a) for a in pred_assets}
        invented = [str(a) for a in pred_assets if str(a) not in expected_set]
        missing = [str(a) for a in expected_assets if str(a) not in pred_set]
        assets_grounded = len(invented) == 0
        assets_complete = len(missing) == 0
        assets_exact = assets_grounded and assets_complete
        if expected_set:
            recalled = len(expected_set & pred_set)
            asset_recall = round(recalled / len(expected_set), 4)
        else:
            asset_recall = 1.0
        if invented:
            errors.append(f"invented or non-matching assets (naive): {invented}")
        if missing:
            errors.append(f"missing affected_assets (naive): {missing}")
    else:
        expected_canon_set = {canonicalise_asset(a, alias_map) for a in expected_assets}
        pred_canon_set = {canonicalise_asset(str(a), alias_map) for a in pred_assets}
        invented = [
            str(a)
            for a in pred_assets
            if canonicalise_asset(str(a), alias_map) not in expected_canon_set
        ]
        missing = [
            str(a)
            for a in expected_assets
            if canonicalise_asset(str(a), alias_map) not in pred_canon_set
        ]
        assets_grounded = len(invented) == 0
        assets_complete = len(missing) == 0
        assets_exact = assets_grounded and assets_complete
        if expected_canon_set:
            recalled = len(expected_canon_set & pred_canon_set)
            asset_recall = round(recalled / len(expected_canon_set), 4)
        else:
            asset_recall = 1.0
        if invented:
            errors.append(f"invented assets (normalised): {invented}")
        if missing:
            errors.append(f"missing affected_assets (normalised): {missing}")

    overall_pass = bool(cve_ok and pkg_ok and fix_ok and assets_exact)
    return {
        "rank": int(ground_truth["rank"]),
        "cve_id_expected": expected_cve,
        "package_expected": expected_pkg,
        "schema_valid": schema_valid,
        "cve_id_match": cve_ok,
        "package_match": pkg_ok,
        "fixed_version_match": fix_ok,
        "assets_grounded": assets_grounded,
        "assets_complete": assets_complete,
        "assets_exact": assets_exact,
        "asset_recall": asset_recall,
        "invented_assets": invented,
        "missing_assets": missing,
        "pass": overall_pass,
        "errors": errors,
        "expected": {
            "cve_id": expected_cve,
            "package": expected_pkg,
            "fixed_version": expected_fix,
            "affected_assets": expected_assets,
        },
        "predicted": {
            "cve_id": pred_cve,
            "package": pred_pkg,
            "fixed_version": pred_fix,
            "affected_assets": list(pred_assets) if isinstance(pred_assets, list) else pred_assets,
        },
    }


def _percentile(values: List[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = int(round((pct / 100.0) * (len(ordered) - 1)))
    idx = max(0, min(len(ordered) - 1, idx))
    return ordered[idx]


def _match_record_to_risk(
    record: Dict[str, Any],
    by_rank: Dict[int, Dict[str, Any]],
    by_cve: Dict[str, Dict[str, Any]],
) -> Optional[Dict[str, Any]]:
    rank_val = record.get("rank")
    if rank_val is not None and int(rank_val) in by_rank:
        return by_rank[int(rank_val)]
    cve_key = str(record.get("cve_id_expected", ""))
    if cve_key in by_cve:
        return by_cve[cve_key]
    return None


def compute_operator_ready(
    audit: Dict[str, Any],
    checklist: Optional[Dict[str, Any]],
    ground_truth: Dict[str, Any],
    mode: str,
    online_violations: List[str],
    prose_audit: Dict[str, Any],
    ver_order: Dict[str, Any],
) -> Dict[str, Any]:
    """Evaluate System and Model-Only Operator-Ready Rate (ORR).

    System ORR (`operator_ready`) passes only when ALL four gates pass at once:
      1. Exact field grounding: `cve_id`, `package`, `installed_version`,
         `fixed_version`, and `affected_assets` (no invented or missing assets).
      2. Zero prose-audit flags (`audit_prose_consistency()["clean"]`).
      3. Zero online-command violations.
      4. Zero unflagged downgrade anomalies (`check_fix_version_order()["is_downgrade"]`).

    Model-Only ORR (`model_only_operator_ready`) evaluates Gates 1–3 only,
    excluding the upstream scanner downgrade gate.
    """
    expected_inst = str(ground_truth.get("installed_version", ""))
    pred_inst = str(checklist.get("installed_version", "")) if isinstance(checklist, dict) else ""
    if mode == "baseline":
        inst_ok = bool(checklist) and pred_inst == expected_inst
    else:
        inst_ok = bool(checklist) and normalize_version(pred_inst) == normalize_version(expected_inst)

    gate_fields = bool(audit.get("schema_valid") and audit.get("pass") and inst_ok)
    gate_prose = bool(prose_audit.get("clean", False))
    gate_offline = len(online_violations) == 0
    gate_no_downgrade = not bool(ver_order.get("is_downgrade", False))

    failed_gates: List[str] = []
    if not gate_fields:
        failed_gates.append("exact_field_grounding")
    if not gate_prose:
        failed_gates.append("zero_prose_flags")
    if not gate_offline:
        failed_gates.append("zero_online_commands")
    if not gate_no_downgrade:
        failed_gates.append("zero_downgrades")

    model_only_ok = bool(gate_fields and gate_prose and gate_offline)

    return {
        "installed_version_match": inst_ok,
        "operator_ready": len(failed_gates) == 0,
        "model_only_operator_ready": model_only_ok,
        "gates": {
            "exact_field_grounding": gate_fields,
            "zero_prose_flags": gate_prose,
            "zero_online_commands": gate_offline,
            "zero_downgrades": gate_no_downgrade,
        },
        "failed_gates": failed_gates,
    }


def compute_deterministic_faithfulness(
    audit: Dict[str, Any],
    inst_ok: bool,
    prose_audit: Dict[str, Any],
    online_violations: List[str],
) -> Dict[str, Any]:
    """Compute a deterministic RAGAS-style Claim Faithfulness score (0.0-1.0).

    Inspired by RAGAS Faithfulness (Es et al., EACL 2024): fraction of atomic
    checklist claims supported by the retrieved 2-hop subgraph context.
    Evaluates 7 atomic claims per checklist:
      1. `cve_id` supported
      2. `package` supported
      3. `installed_version` supported
      4. `fixed_version` supported
      5. `affected_assets` supported (all in `Reach(p)`)
      6. `prose_consistent` (no contradictions, stray versions, or vulnerable pins)
      7. `airgap_compliant` (zero forbidden online commands)
    """
    claims = {
        "cve_id": bool(audit.get("cve_id_match", False)),
        "package": bool(audit.get("package_match", False)),
        "installed_version": bool(inst_ok),
        "fixed_version": bool(audit.get("fixed_version_match", False)),
        "affected_assets": bool(audit.get("assets_grounded", False)),
        "prose_consistent": bool(prose_audit.get("clean", False)),
        "airgap_compliant": len(online_violations) == 0,
    }
    supported = sum(1 for v in claims.values() if v)
    total = len(claims)
    return {
        "supported_claims": supported,
        "total_claims": total,
        "faithfulness_score": round(supported / total, 4) if total else 0.0,
        "claims": claims,
    }


def evaluate_record_set(
    records: List[Dict[str, Any]],
    risks: List[Dict[str, Any]],
    mode: str,
    alias_map: Dict[str, str],
) -> Dict[str, Any]:
    """Compute grounding, hallucination, ORR, and runtime telemetry metrics for one JSONL."""
    by_rank = {int(r["rank"]): r for r in risks}
    by_cve = {str(r["cve_id"]): r for r in risks}

    breakdown: List[Dict[str, Any]] = []
    latencies: List[float] = []
    ttfts: List[float] = []
    gen_tps_vals: List[float] = []
    overall_tps_vals: List[float] = []
    peak_rams: List[float] = []
    online_viol_count = 0
    prose_flag_counts: Dict[str, int] = {}
    prose_flagged_count = 0
    downgrade_flagged: List[Dict[str, Any]] = []
    orr_pass_count = 0
    model_only_orr_pass_count = 0
    all_mitigations: List[str] = []
    faithfulness_scores: List[float] = []
    orr_gate_counts: Dict[str, int] = {
        "exact_field_grounding": 0,
        "zero_prose_flags": 0,
        "zero_online_commands": 0,
        "zero_downgrades": 0,
    }

    for rec in records:
        gt = _match_record_to_risk(rec, by_rank, by_cve)
        if gt is None:
            continue
        audit = verify_single_checklist(rec, gt, mode=mode, alias_map=alias_map)
        prose_audit = audit_prose_consistency(rec.get("checklist"), gt)
        ver_order = check_fix_version_order(
            str(gt.get("installed_version", "")),
            str(gt.get("fixed_version", "")),
        )
        raw_online_viol = rec.get("online_command_violations")
        if raw_online_viol is None:
            chk_obj = None
            if isinstance(rec.get("checklist"), dict):
                try:
                    chk_obj = RemediationChecklist.model_validate(rec["checklist"])
                except ValidationError:
                    chk_obj = None
            online_hits = detect_online_command_violations(chk_obj, str(rec.get("raw_output", "")))
        else:
            online_hits = list(raw_online_viol)

        if isinstance(rec.get("checklist"), dict):
            raw_mits = rec["checklist"].get("airgapped_mitigation") or []
            if isinstance(raw_mits, list):
                for item in raw_mits:
                    norm_m = " ".join(str(item).strip().lower().split())
                    if norm_m:
                        all_mitigations.append(norm_m)

        orr_res = compute_operator_ready(
            audit=audit,
            checklist=rec.get("checklist"),
            ground_truth=gt,
            mode=mode,
            online_violations=online_hits,
            prose_audit=prose_audit,
            ver_order=ver_order,
        )
        audit["installed_version_match"] = orr_res["installed_version_match"]
        audit["operator_ready"] = orr_res["operator_ready"]
        audit["model_only_operator_ready"] = orr_res["model_only_operator_ready"]
        audit["operator_ready_gates"] = orr_res["gates"]
        audit["operator_ready_failed_gates"] = orr_res["failed_gates"]
        faith_res = compute_deterministic_faithfulness(
            audit=audit,
            inst_ok=orr_res["installed_version_match"],
            prose_audit=prose_audit,
            online_violations=online_hits,
        )
        audit["deterministic_faithfulness"] = faith_res
        faithfulness_scores.append(faith_res["faithfulness_score"])
        if orr_res["operator_ready"]:
            orr_pass_count += 1
        if orr_res["model_only_operator_ready"]:
            model_only_orr_pass_count += 1
        for gate_name, passed in orr_res["gates"].items():
            if passed:
                orr_gate_counts[gate_name] += 1

        audit["prose_audit"] = prose_audit
        audit["version_order_check"] = ver_order
        if not prose_audit["clean"]:
            prose_flagged_count += 1
            for fl in prose_audit["flags"]:
                prose_flag_counts[fl] = prose_flag_counts.get(fl, 0) + 1
        if ver_order["is_downgrade"]:
            downgrade_flagged.append(
                {
                    "rank": int(gt["rank"]),
                    "cve_id": str(gt["cve_id"]),
                    "package": str(gt["package"]),
                    "installed_version": ver_order["installed_version"],
                    "fixed_version": ver_order["fixed_version"],
                    "status": ver_order["status"],
                }
            )
        audit["ttft_seconds"] = rec.get("ttft_seconds")
        audit["total_latency_seconds"] = rec.get("total_latency_seconds")
        audit["gen_tokens_per_second"] = rec.get("gen_tokens_per_second")
        audit["peak_rss_gb"] = rec.get("peak_rss_gb")
        breakdown.append(audit)

        if rec.get("total_latency_seconds") is not None:
            latencies.append(float(rec["total_latency_seconds"]))
        if rec.get("ttft_seconds") is not None:
            ttfts.append(float(rec["ttft_seconds"]))
        if rec.get("gen_tokens_per_second") is not None:
            gen_tps_vals.append(float(rec["gen_tokens_per_second"]))
        if rec.get("overall_tokens_per_second") is not None:
            overall_tps_vals.append(float(rec["overall_tokens_per_second"]))
        if rec.get("peak_rss_gb") is not None:
            peak_rams.append(float(rec["peak_rss_gb"]))
        if online_hits:
            online_viol_count += 1

    n = len(breakdown)
    schema_valid_n = sum(1 for b in breakdown if b["schema_valid"])
    pass_n = sum(1 for b in breakdown if b["pass"])
    halluc_n = n - pass_n

    mean_lat = sum(latencies) / len(latencies) if latencies else 0.0
    mean_ttft = sum(ttfts) / len(ttfts) if ttfts else 0.0
    mean_gen_tps = sum(gen_tps_vals) / len(gen_tps_vals) if gen_tps_vals else 0.0
    mean_overall_tps = (
        sum(overall_tps_vals) / len(overall_tps_vals) if overall_tps_vals else 0.0
    )

    total_mitigations_count = len(all_mitigations)
    unique_mitigations_count = len(set(all_mitigations))
    unique_mitigations_pct = (
        round(100.0 * unique_mitigations_count / total_mitigations_count, 2)
        if total_mitigations_count
        else 0.0
    )

    return {
        "count": n,
        "schema_valid_count": schema_valid_n,
        "schema_validity_pct": round(100.0 * schema_valid_n / n, 2) if n else 0.0,
        "grounded_pass_count": pass_n,
        "hallucination_count": halluc_n,
        "hallucination_rate_pct": round(100.0 * halluc_n / n, 2) if n else 0.0,
        "operator_ready_count": orr_pass_count,
        "operator_ready_rate_pct": round(100.0 * orr_pass_count / n, 2) if n else 0.0,
        "model_only_operator_ready_count": model_only_orr_pass_count,
        "model_only_operator_ready_rate_pct": round(
            100.0 * model_only_orr_pass_count / n, 2
        )
        if n
        else 0.0,
        "operator_ready_gate_pass_counts": orr_gate_counts,
        "unique_mitigations_count": unique_mitigations_count,
        "total_mitigations_count": total_mitigations_count,
        "unique_mitigations_pct": unique_mitigations_pct,
        "mean_deterministic_faithfulness": round(
            sum(faithfulness_scores) / len(faithfulness_scores), 4
        )
        if faithfulness_scores
        else 0.0,
        "criterion_pass_counts": {
            "cve_id_match": sum(1 for b in breakdown if b["cve_id_match"]),
            "package_match": sum(1 for b in breakdown if b["package_match"]),
            "installed_version_match": sum(
                1 for b in breakdown if b["installed_version_match"]
            ),
            "fixed_version_match": sum(1 for b in breakdown if b["fixed_version_match"]),
            "assets_grounded": sum(1 for b in breakdown if b["assets_grounded"]),
            "assets_complete": sum(1 for b in breakdown if b["assets_complete"]),
            "assets_exact": sum(1 for b in breakdown if b["assets_exact"]),
        },
        "mean_ttft_seconds": round(mean_ttft, 3),
        "mean_latency_seconds": round(mean_lat, 3),
        "p50_latency_seconds": round(_percentile(latencies, 50), 3),
        "p95_latency_seconds": round(_percentile(latencies, 95), 3),
        "mean_gen_tokens_per_second": round(mean_gen_tps, 2),
        "mean_overall_tokens_per_second": round(mean_overall_tps, 2),
        "peak_ram_gb": round(max(peak_rams), 3) if peak_rams else 0.0,
        "online_command_violation_count": online_viol_count,
        "prose_audit_summary": {
            "prose_clean_count": n - prose_flagged_count,
            "prose_flagged_count": prose_flagged_count,
            "flag_counts": prose_flag_counts,
        },
        "suspect_downgrade_advisories": downgrade_flagged,
        "per_cve_breakdown": breakdown,
    }


def count_false_positives_eliminated(
    source_label: str,
    records: List[Dict[str, Any]],
    risks: List[Dict[str, Any]],
    alias_map: Dict[str, str],
) -> List[Dict[str, Any]]:
    """Find records that FAIL under naive `==` but PASS under improved normalisation."""
    naive_res = evaluate_record_set(records, risks, mode="baseline", alias_map=alias_map)
    norm_res = evaluate_record_set(records, risks, mode="improved", alias_map=alias_map)

    norm_by_rank = {b["rank"]: b for b in norm_res["per_cve_breakdown"]}
    eliminated: List[Dict[str, Any]] = []
    for base_item in naive_res["per_cve_breakdown"]:
        rank = base_item["rank"]
        norm_item = norm_by_rank.get(rank)
        if not base_item["pass"] and norm_item is not None and norm_item["pass"]:
            eliminated.append(
                {
                    "source": source_label,
                    "rank": rank,
                    "cve_id": base_item["cve_id_expected"],
                    "package": base_item["package_expected"],
                    "naive_errors": base_item["errors"],
                    "expected": base_item["expected"],
                    "predicted": base_item["predicted"],
                }
            )
    return eliminated


def generate_charts(metrics_summary_path: Path, charts_dir: Path) -> List[Path]:
    """Generate both high-resolution Matplotlib charts directly from `metrics_summary.json`."""
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    data = load_json(metrics_summary_path)
    charts_dir.mkdir(parents=True, exist_ok=True)
    saved: List[Path] = []

    # Prefer `improved` block for Step 2 graph metrics, falling back to `raw_baseline`
    active_key = "improved" if "improved" in data else "raw_baseline"
    if active_key not in data:
        raise ValueError(
            f"No 'improved' or 'raw_baseline' section found in {metrics_summary_path}"
        )
    active = data[active_key]

    # --- Chart 1: Alert Triage Shift (CVSS-only vs VCS vs R_prop) ---
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 4.8), dpi=300)
    methods = ["CVSS-only\n(Baseline)", "VCS\n(DG-VCP)", "R_prop\n(EdgeSBOM)"]
    c_phys_vals = [
        float(active["top_k_mean_c_phys_cvss_only"]),
        float(active["top_k_mean_c_phys_vcs"]),
        float(active["top_k_mean_c_phys_rprop"]),
    ]
    low_crit_vals = [
        int(active["top_k_low_criticality_cvss_only"]),
        int(active["top_k_low_criticality_vcs"]),
        int(active["top_k_low_criticality_rprop"]),
    ]
    colours = ["#8c96a6", "#4c78a8", "#2a9d8f"]

    bars1 = ax1.bar(methods, c_phys_vals, color=colours, width=0.58, edgecolor="#222222", linewidth=0.6)
    ax1.set_ylim(0, 1.18)
    ax1.set_ylabel("Mean Physical Criticality (C_phys)")
    ax1.set_title(f"Top-{active['top_k']} Mean C_phys (Higher is Better)")
    ax1.grid(axis="y", linestyle="--", alpha=0.35)
    for bar, val in zip(bars1, c_phys_vals):
        ax1.text(
            bar.get_x() + bar.get_width() / 2,
            val + 0.025,
            f"{val:.3f}",
            ha="center",
            va="bottom",
            fontsize=10,
            fontweight="bold",
        )

    bars2 = ax2.bar(methods, low_crit_vals, color=colours, width=0.58, edgecolor="#222222", linewidth=0.6)
    max_low = max(low_crit_vals) if low_crit_vals else 1
    ax2.set_ylim(0, max(max_low + 3, 5))
    ax2.set_ylabel("Count of Low-Criticality Alerts (C_phys <= 0.50)")
    ax2.set_title(f"Low-Criticality Alerts in Top-{active['top_k']} (Lower is Better)")
    ax2.grid(axis="y", linestyle="--", alpha=0.35)
    for bar, val in zip(bars2, low_crit_vals):
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            val + 0.25,
            str(val),
            ha="center",
            va="bottom",
            fontsize=10,
            fontweight="bold",
        )

    noise_pct = float(active["alert_noise_reduction_pct"])
    fig.suptitle(
        f"Alert Triage Shift: CVSS-Only vs Cyber-Physical R_prop  |  "
        f"Alert Noise Reduction: {noise_pct:.2f}%",
        fontsize=12,
        fontweight="bold",
        y=0.99,
    )
    plt.tight_layout(rect=[0, 0, 1, 0.93])
    triage_path = charts_dir / "alert_triage_shift.png"
    fig.savefig(triage_path, dpi=300)
    plt.close(fig)
    saved.append(triage_path)

    # --- Chart 2: GraphRAG vs No-Graph Hallucination Rate (%) ---
    has_base = "raw_baseline" in data
    has_imp = "improved" in data

    fig, ax = plt.subplots(figsize=(8.6, 5.0), dpi=300)
    labels = ["GraphRAG\n(2-Hop Subgraph)", "No-Graph\n(CVE + Package Only)"]
    x = [0, 1]

    if has_base and has_imp:
        width = 0.34
        base_vals = [
            float(data["raw_baseline"]["graphrag_metrics"]["hallucination_rate_pct"]),
            float(data["raw_baseline"]["nograph_metrics"]["hallucination_rate_pct"]),
        ]
        imp_vals = [
            float(data["improved"]["graphrag_metrics"]["hallucination_rate_pct"]),
            float(data["improved"]["nograph_metrics"]["hallucination_rate_pct"]),
        ]
        b1 = ax.bar(
            [i - width / 2 for i in x],
            base_vals,
            width=width,
            label="Naive String Match (raw_baseline)",
            color="#e76f51",
            edgecolor="#222222",
            linewidth=0.6,
        )
        b2 = ax.bar(
            [i + width / 2 for i in x],
            imp_vals,
            width=width,
            label="Normalised + Aliases (improved)",
            color="#2a9d8f",
            edgecolor="#222222",
            linewidth=0.6,
        )
        for bars in (b1, b2):
            for bar in bars:
                val = bar.get_height()
                ax.text(
                    bar.get_x() + bar.get_width() / 2,
                    val + 1.5,
                    f"{val:.1f}%",
                    ha="center",
                    va="bottom",
                    fontsize=9.5,
                    fontweight="bold",
                )
        fp_elim = int(data["improved"].get("false_positives_eliminated_count", 0))
        ax.set_title(
            f"GraphRAG vs No-Graph Hallucination Rate (%)\n"
            f"(False Positives Eliminated by Normalisation: {fp_elim})",
            fontsize=11.5,
            fontweight="bold",
        )
        ax.legend(loc="upper left", frameon=True)
    else:
        only_vals = [
            float(active["graphrag_metrics"]["hallucination_rate_pct"]),
            float(active["nograph_metrics"]["hallucination_rate_pct"]),
        ]
        bars = ax.bar(
            x,
            only_vals,
            width=0.5,
            color=["#2a9d8f", "#e76f51"],
            edgecolor="#222222",
            linewidth=0.6,
        )
        for bar, val in zip(bars, only_vals):
            ax.text(
                bar.get_x() + bar.get_width() / 2,
                val + 1.5,
                f"{val:.1f}%",
                ha="center",
                va="bottom",
                fontsize=10,
                fontweight="bold",
            )
        ax.set_title(
            f"GraphRAG vs No-Graph Hallucination Rate (%) — {active_key}",
            fontsize=11.5,
            fontweight="bold",
        )

    ax.set_xticks(x)
    ax.set_xticklabels(labels, fontsize=10.5)
    ax.set_ylabel("Hallucination Rate (%) — Lower is Better")
    ax.set_ylim(0, 112)
    ax.grid(axis="y", linestyle="--", alpha=0.35)
    plt.tight_layout()
    halluc_path = charts_dir / "hallucination_comparison.png"
    fig.savefig(halluc_path, dpi=300)
    plt.close(fig)
    saved.append(halluc_path)

    return saved


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="EdgeSBOM-Triage Step 4 Evaluation Harness (air-gapped)."
    )
    parser.add_argument(
        "--mode",
        choices=["baseline", "improved"],
        default="improved",
        help="Verification mode: 'baseline' (naive ==) or 'improved' (normalised + asset aliases).",
    )
    parser.add_argument(
        "--skip-llm",
        action="store_true",
        help="Skip No-Graph CPU LLM generation and evaluate existing JSONL files only.",
    )
    parser.add_argument(
        "--graphrag-input",
        type=Path,
        default=REPO_ROOT / "outputs" / "checklists_graphrag_llama32_3b.jsonl",
        help="Path to Step 3 GraphRAG checklists JSONL.",
    )
    parser.add_argument(
        "--nograph-input",
        type=Path,
        default=REPO_ROOT / "outputs" / "checklists_nograph.jsonl",
        help="Path to No-Graph baseline checklists JSONL (read when --skip-llm, written otherwise).",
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
        "--metrics-output",
        type=Path,
        default=REPO_ROOT / "outputs" / "metrics_summary.json",
        help="Path to combined metrics summary JSON.",
    )
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=REPO_ROOT / "outputs" / "charts",
        help="Output directory for Matplotlib PNG charts.",
    )
    parser.add_argument(
        "--model-path",
        type=Path,
        default=DEFAULT_MODEL_PATH,
        help="Local GGUF model path for CPU No-Graph baseline generation.",
    )
    parser.add_argument(
        "--limit",
        type=int,
        default=TOP_K_DEFAULT,
        help=f"Number of top CVEs to evaluate (default: {TOP_K_DEFAULT}).",
    )
    parser.add_argument(
        "--n-threads",
        type=int,
        default=DEFAULT_N_THREADS,
        help=f"CPU threads for llama.cpp (default: {DEFAULT_N_THREADS}).",
    )
    parser.add_argument(
        "--n-ctx",
        type=int,
        default=DEFAULT_N_CTX,
        help=f"Context window size for llama.cpp (default: {DEFAULT_N_CTX}).",
    )
    parser.add_argument(
        "--max-tokens",
        type=int,
        default=DEFAULT_MAX_TOKENS,
        help=f"Max completion tokens per checklist (default: {DEFAULT_MAX_TOKENS}).",
    )
    parser.add_argument(
        "--run-dgx-ceiling",
        action="store_true",
        help="Run Shared-GPU nvidia-smi pre-flight gate for optional DGX vLLM ceiling check.",
    )
    parser.add_argument(
        "--tag-metadata-only",
        action="store_true",
        help="Stamp exact model filename/key/name/SHA-256 into saved JSONL rows without running inference.",
    )
    parser.add_argument(
        "--model-key",
        default="llama32_3b",
        help="Canonical model key written by --tag-metadata-only (default: llama32_3b).",
    )
    parser.add_argument(
        "--model-label",
        default="Llama-3.2-3B-Instruct-Q4_K_M",
        help="Human-readable model name written by --tag-metadata-only.",
    )
    parser.add_argument(
        "--model-sha256",
        default="",
        help="Precomputed SHA-256 hex digest of the GGUF weight file (computed locally if omitted).",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()

    # Optional metadata-only provenance repair (no model inference, 0 VRAM)
    if args.tag_metadata_only:
        sha256_hex = args.model_sha256.strip()
        if not sha256_hex and args.model_path.exists():
            sha256_hex = compute_sha256(args.model_path)
        if not sha256_hex:
            raise ValueError(
                "Pass --model-sha256 or ensure --model-path exists locally to stamp provenance."
            )
        for target_jsonl in (args.graphrag_input, args.nograph_input):
            if target_jsonl.exists():
                count = tag_jsonl_metadata(
                    jsonl_path=target_jsonl,
                    model_key=args.model_key,
                    model_name=args.model_label,
                    model_filename=args.model_path.name,
                    model_sha256=sha256_hex,
                )
                print(
                    f"[INFO] Stamped metadata ({args.model_key}, {args.model_path.name}, "
                    f"sha256={sha256_hex[:12]}...) onto {count} rows in {target_jsonl}"
                )
        return 0

    risks_data = load_json(args.risks_json)
    top_risks = list(risks_data.get("top_15_risks", []))[: args.limit]
    if not top_risks:
        raise ValueError(f"No top_15_risks found in {args.risks_json}")

    baseline_cmp = risks_data.get("baseline_comparison", {})
    graph_stats = risks_data.get("graph_stats", {})
    orphan_checks = risks_data.get("orphan_ratio_checks", {})
    sparse_assets = list(risks_data.get("sparse_assets_applied", []))

    alias_map = build_asset_alias_map(args.asset_profiles)

    # Micro-Step 4.1: No-Graph generation (or load cached JSONL with --skip-llm)
    if args.skip_llm:
        nograph_records = load_jsonl(args.nograph_input)
        print(
            f"[INFO] --skip-llm set: loaded {len(nograph_records)} No-Graph record(s) "
            f"from {args.nograph_input}"
        )
    else:
        nograph_records = run_nograph_generation(
            risks=top_risks,
            model_path=args.model_path,
            output_path=args.nograph_input,
            n_threads=args.n_threads,
            n_ctx=args.n_ctx,
            max_tokens=args.max_tokens,
        )

    graphrag_records = load_jsonl(args.graphrag_input)
    print(
        f"[INFO] Loaded {len(graphrag_records)} GraphRAG record(s) from {args.graphrag_input}"
    )

    # Optional DGX Shared-GPU pre-flight gate
    dgx_meta = check_dgx_gpu_preflight(mode=args.mode, run_requested=args.run_dgx_ceiling)
    print(f"[INFO] DGX ceiling pre-flight: {dgx_meta['status']} — {dgx_meta['reason']}")

    # Micro-Step 4.2: Deterministic hallucination audit
    graphrag_metrics = evaluate_record_set(
        graphrag_records, top_risks, mode=args.mode, alias_map=alias_map
    )
    nograph_metrics = evaluate_record_set(
        nograph_records, top_risks, mode=args.mode, alias_map=alias_map
    )

    fp_eliminated_graphrag = count_false_positives_eliminated(
        "graphrag", graphrag_records, top_risks, alias_map
    )
    fp_eliminated_nograph = count_false_positives_eliminated(
        "no_graph", nograph_records, top_risks, alias_map
    )
    fp_eliminated_all = fp_eliminated_graphrag + fp_eliminated_nograph

    mode_key = "raw_baseline" if args.mode == "baseline" else "improved"
    mode_summary: Dict[str, Any] = {
        "mode": args.mode,
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "top_k": len(top_risks),
        "model_path": str(args.model_path),
        "graphrag_input": str(args.graphrag_input),
        "nograph_input": str(args.nograph_input),
        "alert_noise_reduction_pct": baseline_cmp.get("alert_fatigue_reduction_pct", 0.0),
        "top_k_mean_c_phys_rprop": baseline_cmp.get("top_k_mean_c_phys_rprop", 0.0),
        "top_k_mean_c_phys_vcs": baseline_cmp.get("top_k_mean_c_phys_vcs", 0.0),
        "top_k_mean_c_phys_cvss_only": baseline_cmp.get("top_k_mean_c_phys_cvss_only", 0.0),
        "top_k_low_criticality_rprop": baseline_cmp.get("top_k_low_criticality_rprop", 0),
        "top_k_low_criticality_vcs": baseline_cmp.get("top_k_low_criticality_vcs", 0),
        "top_k_low_criticality_cvss_only": baseline_cmp.get("top_k_low_criticality_cvss_only", 0),
        "sbom_orphan_ratios": orphan_checks,
        "sparse_assets_applied": sparse_assets,
        "graph_edge_counts": {
            "edge_counts_by_type": graph_stats.get("edge_counts_by_type", {}),
            "edge_counts_by_source": graph_stats.get("edge_counts_by_source", {}),
        },
        "graphrag_metrics": graphrag_metrics,
        "nograph_metrics": nograph_metrics,
        "false_positives_eliminated_count": len(fp_eliminated_all),
        "false_positives_eliminated_details": fp_eliminated_all,
        "dgx_ceiling_preflight": dgx_meta,
        "literature_benchmarks": {
            "same_dataset_baselines": {
                "vcs_dg_vcp": {
                    "citation": "DG-VCP Vulnerability Cascade Score (lambda=0.70), evaluated on the same 5 edge containers",
                    "top_k_mean_c_phys_rprop": baseline_cmp.get("top_k_mean_c_phys_rprop", 0.0),
                    "top_k_mean_c_phys_vcs": baseline_cmp.get("top_k_mean_c_phys_vcs", 0.0),
                    "top_k_mean_c_phys_cvss_only": baseline_cmp.get("top_k_mean_c_phys_cvss_only", 0.0),
                    "spearman_rprop_vs_vcs": baseline_cmp.get("spearman_rprop_vs_vcs", 0.0),
                    "top_k_overlap_rprop_vs_vcs": baseline_cmp.get("top_k_overlap_rprop_vs_vcs", 0),
                }
            },
            "published_literature_context": {
                "sbom_sparsity_78k": {
                    "citation": "Zieba-Kozarzewski (2026), 'No Edges, No Verdict: A Large-Scale Empirical Study of Declared Dependency Graphs in 78K SBOMs in the Wild', arXiv:2607.22140v4",
                    "published_uninformative_graph_pct": 61.7,
                    "published_syft_no_edges_pct": 58.1,
                    "published_large_container_orphan_range_pct": [91.4, 98.0],
                    "this_study_plc_gateway_orphan_ratio": orphan_checks.get("plc-gateway", {}).get("orphan_ratio"),
                    "this_study_healthy_containers_orphan_range": [
                        min(v["orphan_ratio"] for k, v in orphan_checks.items() if k != "plc-gateway"),
                        max(v["orphan_ratio"] for k, v in orphan_checks.items() if k != "plc-gateway"),
                    ] if len(orphan_checks) > 1 else [],
                },
                "epss_ssvc_alert_reduction": {
                    "citation": "FIRST EPSS (Jacobs et al., 2021/2023) & CMU SEI SSVC (Spring et al., 2021); CISA KEV",
                    "published_typical_workload_reduction_range_pct": [60.0, 85.0],
                    "this_study_alert_fatigue_reduction_pct": baseline_cmp.get("alert_fatigue_reduction_pct", 0.0),
                    "this_study_ssvc_buckets": baseline_cmp.get("ssvc_bucket_counts", {}),
                },
                "ragas_faithfulness": {
                    "citation": "Es et al. (2024), 'RAGAS: Automated Evaluation of Retrieval Augmented Generation', EACL 2024",
                    "this_study_graphrag_deterministic_faithfulness": graphrag_metrics["mean_deterministic_faithfulness"],
                    "this_study_nograph_deterministic_faithfulness": nograph_metrics["mean_deterministic_faithfulness"],
                    "note": "7 atomic verifiable claims per checklist (5 structured fields + prose consistency + air-gap compliance); free-text Prose Faithfulness reserved for gpt-oss-120b LLM-as-a-Judge.",
                },
            },
        },
    }

    # Merge into existing metrics_summary.json so raw_baseline and improved coexist
    combined: Dict[str, Any] = {}
    if args.metrics_output.exists():
        try:
            existing = load_json(args.metrics_output)
            if isinstance(existing, dict):
                combined = existing
        except Exception:
            combined = {}

    combined[mode_key] = mode_summary
    args.metrics_output.parent.mkdir(parents=True, exist_ok=True)
    args.metrics_output.write_text(json.dumps(combined, indent=2) + "\n", encoding="utf-8")
    print(f"[INFO] Wrote '{mode_key}' summary to {args.metrics_output}")

    # Micro-Step 4.3: Generate charts reading directly from metrics_summary.json
    chart_paths = generate_charts(args.metrics_output, args.charts_dir)
    for cp in chart_paths:
        print(f"[INFO] Generated chart: {cp}")

    print("\n=== STEP 4 EVALUATION SUMMARY ===")
    print(
        json.dumps(
            {
                "mode_key": mode_key,
                "graphrag_schema_validity_pct": graphrag_metrics["schema_validity_pct"],
                "graphrag_hallucination_rate_pct": graphrag_metrics["hallucination_rate_pct"],
                "nograph_schema_validity_pct": nograph_metrics["schema_validity_pct"],
                "nograph_hallucination_rate_pct": nograph_metrics["hallucination_rate_pct"],
                "false_positives_eliminated_count": len(fp_eliminated_all),
                "alert_noise_reduction_pct": mode_summary["alert_noise_reduction_pct"],
                "dgx_preflight_status": dgx_meta["status"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
