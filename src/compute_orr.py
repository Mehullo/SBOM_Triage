"""Compute Operator-Ready Rate (ORR) across saved EdgeSBOM-Triage model outputs.

Zero external network calls and zero model inference. Scores saved JSONL
and JSON array files in `outputs/` using the four deterministic ORR gates in
`src/04_eval_harness.py`:
  1. Exact field grounding (`cve_id`, `package`, `installed_version`,
     `fixed_version`, `affected_assets`)
  2. Zero prose-audit flags (`audit_prose_consistency`)
  3. Zero online-command violations (`detect_online_command_violations`)
  4. Zero unflagged downgrade anomalies (`check_fix_version_order`)

Reports both:
  - System ORR (all 4 gates, including the upstream scanner downgrade gate)
  - Model-Only ORR (Gates 1-3 only, excluding the upstream downgrade gate)
  - Unique Mitigations (%) to show distinct vs. repeated advice

Note: Duplicate context-sweep files (`checklists_qwen38_27b_graphrag_ctx*.jsonl`)
and the alias copy (`checklists_graphrag.jsonl`) are skipped from the main
table so each model setup is counted once.

Saves `outputs/orr_summary.json` and prints a Markdown summary table.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

from pydantic import ValidationError

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from src.schemas import RemediationChecklist


def _load_eval_harness():
    spec = importlib.util.spec_from_file_location(
        "eval_harness", REPO_ROOT / "src" / "04_eval_harness.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _normalise_json_array(items: List[Dict[str, Any]], top_risks: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Wrap raw JSON array outputs (from cloud web/chat tests) into harness record format."""
    records: List[Dict[str, Any]] = []
    for idx, item in enumerate(items):
        gt = top_risks[idx] if idx < len(top_risks) else {}
        sv = False
        err = None
        try:
            RemediationChecklist.model_validate(item)
            sv = True
        except ValidationError as exc:
            err = str(exc)
        records.append(
            {
                "rank": int(gt.get("rank", idx + 1)),
                "cve_id_expected": str(gt.get("cve_id", item.get("cve_id", ""))),
                "schema_valid": sv,
                "schema_error": err,
                "checklist": item,
                "raw_output": json.dumps(item),
                "online_command_violations": None,
            }
        )
    return records


MODELS: List[tuple[str, str, str]] = [
    ("Qwen3.8-27B-FP8 (GraphRAG, DGX)", "outputs/checklists_qwen38_27b_graphrag.jsonl", "jsonl"),
    ("GPT-OSS-120B (GraphRAG v2, DGX)", "outputs/checklists_gptoss120b_graphrag_v2.jsonl", "jsonl"),
    ("GPT-OSS-120B (GraphRAG v1 truncated, DGX)", "outputs/checklists_gptoss120b_graphrag.jsonl", "jsonl"),
    ("Qwen3.5-9B (GraphRAG, CPU)", "outputs/checklists_qwen35_9b_graphrag.jsonl", "jsonl"),
    ("GPT-6 Luna (GraphRAG, Web OFF)", "outputs/chatgpt_graphrag.json", "json"),
    ("Llama-3.2-3B-Instruct (GraphRAG, CPU)", "outputs/checklists_graphrag_llama32_3b.jsonl", "jsonl"),
    ("Gemma-4-E4B-it (GraphRAG, CPU)", "outputs/checklists_graphrag_gemma4.jsonl", "jsonl"),
    ("Qwen3.5-4B (GraphRAG, CPU)", "outputs/checklists_graphrag_qwen35.jsonl", "jsonl"),
    ("Qwen3-4B-Instruct-2507 (GraphRAG, CPU)", "outputs/checklists_graphrag_qwen3_4b.jsonl", "jsonl"),
    ("SmolLM3-3B (GraphRAG, CPU)", "outputs/checklists_graphrag_smollm3_3b.jsonl", "jsonl"),
    ("Phi-4-Mini-Instruct (GraphRAG, CPU)", "outputs/checklists_graphrag_phi4_mini.jsonl", "jsonl"),
    ("Ministral-3-3B-Instruct (GraphRAG, CPU)", "outputs/checklists_graphrag_ministral3_3b.jsonl", "jsonl"),
    ("Granite-4.0-Micro (GraphRAG, CPU)", "outputs/checklists_graphrag_granite4_micro.jsonl", "jsonl"),
    ("Mistral-7B (GraphRAG)", "outputs/checklists_mistral7b_graphrag.jsonl", "jsonl"),
    ("Qwen3.8-27B-FP8 (No-Graph, DGX)", "outputs/checklists_qwen38_27b_nograph.jsonl", "jsonl"),
    ("Llama-3.2-3B-Instruct (No-Graph, CPU)", "outputs/checklists_nograph.jsonl", "jsonl"),
    ("GPT-6 Luna (No-Graph, Web OFF)", "outputs/chatgpt_nograph.json", "json"),
    ("GPT-6 Luna (No-Graph, Web ON)", "outputs/chatgpt_nograph_websearch.json", "json"),
    ("Gemini Helium-Medium (No-Graph, Web ON)", "outputs/gemini_helium_medium_nograph_websearch.json", "json"),
    ("Claude Sonnet 5.6 Med (No-Graph, Web ON)", "outputs/claude_sonnet_56_med_nograph_websearch.json", "json"),
]


def main() -> int:
    eh = _load_eval_harness()
    risks_data = eh.load_json(REPO_ROOT / "outputs" / "prioritized_risks.json")
    top_risks = list(risks_data.get("top_15_risks", []))[:15]
    alias_map = eh.build_asset_alias_map(REPO_ROOT / "data" / "asset_profiles.json")

    results: List[Dict[str, Any]] = []
    for label, rel_path, fmt in MODELS:
        full_path = REPO_ROOT / rel_path
        if not full_path.exists():
            continue
        if fmt == "jsonl":
            records = eh.load_jsonl(full_path)
        else:
            raw_items = json.loads(full_path.read_text(encoding="utf-8"))
            records = _normalise_json_array(raw_items, top_risks)

        metrics = eh.evaluate_record_set(
            records=records,
            risks=top_risks,
            mode="improved",
            alias_map=alias_map,
        )
        gates = metrics["operator_ready_gate_pass_counts"]
        results.append(
            {
                "model": label,
                "source_file": rel_path,
                "count": metrics["count"],
                "operator_ready_count": metrics["operator_ready_count"],
                "operator_ready_rate_pct": metrics["operator_ready_rate_pct"],
                "model_only_operator_ready_count": metrics["model_only_operator_ready_count"],
                "model_only_operator_ready_rate_pct": metrics["model_only_operator_ready_rate_pct"],
                "unique_mitigations_count": metrics["unique_mitigations_count"],
                "total_mitigations_count": metrics["total_mitigations_count"],
                "unique_mitigations_pct": metrics["unique_mitigations_pct"],
                "mean_deterministic_faithfulness": metrics["mean_deterministic_faithfulness"],
                "gate_exact_field_grounding": gates["exact_field_grounding"],
                "gate_zero_prose_flags": gates["zero_prose_flags"],
                "gate_zero_online_commands": gates["zero_online_commands"],
                "gate_zero_downgrades": gates["zero_downgrades"],
                "prose_flag_counts": metrics["prose_audit_summary"]["flag_counts"],
            }
        )

    results.sort(
        key=lambda r: (
            -r["operator_ready_rate_pct"],
            -r["model_only_operator_ready_rate_pct"],
            -r["unique_mitigations_pct"],
            -r["gate_zero_prose_flags"],
            -r["gate_exact_field_grounding"],
            r["model"],
        )
    )

    out_path = REPO_ROOT / "outputs" / "orr_summary.json"
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")

    print("| Model | System ORR (4/4) | Model-Only ORR (3/3) | Unique Mitigations | RAGAS-Style Faithfulness | Field Gate | Prose Gate | Downgrade Gate |")
    print("| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |")
    for r in results:
        n = r["count"]
        print(
            f"| {r['model']} | **{r['operator_ready_rate_pct']:.1f}% ({r['operator_ready_count']}/{n})** | "
            f"**{r['model_only_operator_ready_rate_pct']:.1f}% ({r['model_only_operator_ready_count']}/{n})** | "
            f"{r['unique_mitigations_pct']:.1f}% ({r['unique_mitigations_count']}/{r['total_mitigations_count']}) | "
            f"**{r['mean_deterministic_faithfulness']:.4f}** | "
            f"{r['gate_exact_field_grounding']}/{n} | {r['gate_zero_prose_flags']}/{n} | "
            f"{r['gate_zero_downgrades']}/{n} |"
        )
    print(f"\n[OK] Wrote {out_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
