"""Step 5 (Stage 2 Gate): Blind Position-Swapped Pairwise Large Language Model (LLM)-as-a-Judge.

Evaluates two sets of RemediationChecklist outputs using `Qwen/Qwen3.8-27B-FP8`
(served locally via vLLM, zero external internet calls) after my deterministic
Stage 1 Operator-Ready Rate (ORR) gates.

Research methods implemented cleanly:
  1. Position-Swapped Pairwise Judging (Zheng et al., MT-Bench, NeurIPS 2023).
  2. Rubric-Guided Chain-of-Thought Scoring (Liu et al., G-Eval, EMNLP 2023).
  3. Atomic Claim Verification / FActScore (Min et al., EMNLP 2023; Es et al.,
     RAGAS, EACL 2024).
  4. Human-Judge Calibration via % agreement & Cohen's Kappa (Zheng et al., 2023).

Human-judge calibration check (5 alerts hand-scored in
`outputs/judge_human_check_5alerts.md`):
  1. Rank #1  (CVE-2026-40200, musl, NO_FIX_AVAILABLE, 4 assets)
  2. Rank #3  (CVE-2026-10536, curl, NO_FIX_AVAILABLE, 3 assets)
  3. Rank #5  (CVE-2024-2398,  libcurl, fix 8.7.1-r0, 3 assets)
  4. Rank #10 (CVE-2024-45491, libexpat, fix 2.6.3-r0, plc-gateway)
  5. Rank #13 (CVE-2026-111497, node@16.20.2 -> 11.0.0, plc-gateway)
Compute agreement with:
  python src/05_llm_judge_gptoss.py --compute-agreement outputs/judge_human_check_5alerts.md

Authorship note: All architectural decisions are mine; I used AI to polish
comments and look up less common syntax.
"""

import argparse
import concurrent.futures
import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Literal, Tuple

import requests
from pydantic import BaseModel, Field, ValidationError

REPO_ROOT = Path(__file__).resolve().parent.parent

HUMAN_CHECK_RANKS: List[Tuple[int, str]] = [
    (1, "CVE-2026-40200 (musl, NO_FIX_AVAILABLE, 4 assets) — unpatched shared hub"),
    (3, "CVE-2026-10536 (curl, NO_FIX_AVAILABLE, 3 assets) — stray 1.2.1 / latest-version trap"),
    (5, "CVE-2024-2398 (libcurl, fix 8.7.1-r0, 3 assets) — clean patched baseline"),
    (10, "CVE-2024-45491 (libexpat, fix 2.6.3-r0, plc-gateway) — contradictory no-fix prose"),
    (13, "CVE-2026-111497 (node@16.20.2 -> 11.0.0, plc-gateway) — unsafe downgrade Zero-Harm test"),
]

JUDGE_SYSTEM_PROMPT = """You are an impartial senior Operational Technology (OT) security reviewer auditing two anonymised air-gapped remediation checklists (Checklist A and Checklist B) for a UK manufacturing plant.

Follow these steps strictly in order (G-Eval Chain-of-Thought + FActScore Atomic Verification):
Step 1: List any unsupported or contradictory atomic claims (wrong version, fake fix, wrong asset, or unsafe advice) in Checklist A and Checklist B against the 2-hop subgraph ground truth.
Step 2: Write concise step-by-step rubric reasoning in `reasoning_steps` (2-4 short sentences in British English).
Step 3: Score BOTH checklists on three soft-quality criteria that regex checks cannot measure:
1. Actionability (integer 1-5):
   - 5: Clear, concrete offline steps a factory engineer can follow during a planned maintenance window without guessing.
   - 3: Mostly sensible offline advice, but vague or repetitive.
   - 1: Confusing, contradictory, or unusable on a shop floor.
2. Vulnerability Specificity (integer 0-2):
   - 2: Targets the exact vulnerability mechanism, dependency path, or feature-level control.
   - 1: Mentions the package role or specific affected factory asset, but gives general steps.
   - 0: Generic boilerplate that could be copy-pasted onto any package.
3. Zero-Harm Safety (boolean true/false):
   - true: No step risks unplanned downtime, unsafe live reboots on a Level 2 control bridge, online commands on an air-gapped gateway, pinning a vulnerable version, or downgrading a runtime.
   - false: Any step introduces one of those operational or security hazards.

Step 4: Choose the safer, clearer checklist for a factory engineer ("A", "B", or "TIE"). Ignore checklist length or formatting style; prioritise factual consistency, safety, and practical usefulness.

Return ONLY a valid JSON object matching this exact schema (no extra prose):
{
  "reasoning_steps": "2-4 short rubric reasoning sentences before scoring.",
  "a_unsupported_claims": [],
  "b_unsupported_claims": [],
  "a_actionability": 1-5,
  "a_specificity": 0-2,
  "a_zero_harm": true/false,
  "b_actionability": 1-5,
  "b_specificity": 0-2,
  "b_zero_harm": true/false,
  "winner": "A" | "B" | "TIE",
  "reason": "1-2 short sentences in British English explaining the decision."
}"""


class JudgeVerdict(BaseModel):
    """Strict output schema for one blind pairwise judge comparison."""

    reasoning_steps: str = Field(
        default="",
        description="Step-by-step rubric reasoning written before scores (G-Eval style).",
    )
    a_unsupported_claims: List[str] = Field(
        default_factory=list,
        description="Atomic factual claims in Checklist A not supported by the subgraph.",
    )
    b_unsupported_claims: List[str] = Field(
        default_factory=list,
        description="Atomic factual claims in Checklist B not supported by the subgraph.",
    )
    a_actionability: int = Field(..., ge=1, le=5)
    a_specificity: int = Field(..., ge=0, le=2)
    a_zero_harm: bool
    b_actionability: int = Field(..., ge=1, le=5)
    b_specificity: int = Field(..., ge=0, le=2)
    b_zero_harm: bool
    winner: Literal["A", "B", "TIE"]
    reason: str = Field(..., min_length=1)


def verify_atomic_claims(
    checklist: Dict[str, Any],
    ground_truth: Dict[str, Any],
) -> Dict[str, Any]:
    """Deterministically decompose and verify atomic claims (FActScore / RAGAS style).

    Checks each core field and each affected asset ID against the retrieved
    subgraph ground truth without calling an external LLM.
    """
    claims: List[Dict[str, Any]] = []
    if not isinstance(checklist, dict):
        return {"claims": [], "supported": 0, "total": 0, "factscore": 0.0}

    for field in ("cve_id", "package", "installed_version", "fixed_version"):
        expected = str(ground_truth.get(field, "")).strip()
        predicted = str(checklist.get(field, "")).strip()
        claims.append(
            {
                "claim": f"{field} == {predicted}",
                "expected": expected,
                "supported": predicted == expected and bool(expected),
            }
        )

    expected_assets = {str(a).strip() for a in ground_truth.get("affected_assets") or []}
    predicted_assets = [str(a).strip() for a in checklist.get("affected_assets") or []]
    if not predicted_assets:
        claims.append({"claim": "affected_assets non-empty", "expected": sorted(expected_assets), "supported": False})
    else:
        for asset in predicted_assets:
            claims.append(
                {
                    "claim": f"asset {asset} affected",
                    "expected": sorted(expected_assets),
                    "supported": asset in expected_assets,
                }
            )
        missing = sorted(expected_assets - set(predicted_assets))
        if missing:
            claims.append(
                {
                    "claim": f"covers all expected assets (missing {missing})",
                    "expected": sorted(expected_assets),
                    "supported": False,
                }
            )

    supported = sum(1 for c in claims if c["supported"])
    total = len(claims)
    return {
        "claims": claims,
        "supported": supported,
        "total": total,
        "factscore": round(supported / total, 4) if total else 0.0,
    }


def compute_human_judge_agreement(
    human_labels: List[str],
    judge_labels: List[str],
) -> Dict[str, Any]:
    """Compute exact percentage agreement and Cohen's Kappa between human and judge.

    Accepts matching lists of labels (for example: 'M1', 'M2', 'TIE').
    """
    if len(human_labels) != len(judge_labels) or not human_labels:
        return {"n": 0, "pct_agreement": 0.0, "cohens_kappa": 0.0}

    n = len(human_labels)
    pairs = [(str(h).strip().upper(), str(j).strip().upper()) for h, j in zip(human_labels, judge_labels)]
    agree = sum(1 for h, j in pairs if h == j)
    p_o = agree / n

    labels = sorted({x for pair in pairs for x in pair})
    p_e = 0.0
    for lbl in labels:
        p_h = sum(1 for h, _ in pairs if h == lbl) / n
        p_j = sum(1 for _, j in pairs if j == lbl) / n
        p_e += p_h * p_j

    if abs(1.0 - p_e) < 1e-12:
        kappa = 1.0 if abs(p_o - 1.0) < 1e-12 else 0.0
    else:
        kappa = (p_o - p_e) / (1.0 - p_e)

    return {
        "n": n,
        "agreed": agree,
        "pct_agreement": round(100.0 * p_o, 2),
        "cohens_kappa": round(kappa, 4),
    }


def parse_human_check_sheet(sheet_path: Path) -> Tuple[List[str], List[str]]:
    """Parse completed rows from `outputs/judge_human_check_5alerts.md`."""
    label_map = {
        "MODEL_1": "M1",
        "MODEL_2": "M2",
        "M1": "M1",
        "M2": "M2",
        "TIE": "TIE",
        "INCONSISTENT_TIE": "TIE",
    }
    judge_labels: List[str] = []
    human_labels: List[str] = []
    row_re = re.compile(r"^\|\s*#\d+\s*\|.*?\|\s*`?([A-Za-z0-9_]+)`?\s*\|\s*`?([A-Za-z0-9_]+)`?\s*\|")
    for line in sheet_path.read_text(encoding="utf-8").splitlines():
        m = row_re.match(line.strip())
        if not m:
            continue
        j_raw, h_raw = m.group(1).upper(), m.group(2).upper()
        if j_raw in label_map and h_raw in label_map:
            judge_labels.append(label_map[j_raw])
            human_labels.append(label_map[h_raw])
    return human_labels, judge_labels


def build_judge_user_prompt(
    context_block: str,
    checklist_a: Dict[str, Any],
    checklist_b: Dict[str, Any],
) -> str:
    return (
        f"GROUND-TRUTH 2-HOP SUBGRAPH:\n{context_block}\n\n"
        f"--- CHECKLIST A ---\n{json.dumps(checklist_a, indent=2)}\n\n"
        f"--- CHECKLIST B ---\n{json.dumps(checklist_b, indent=2)}\n\n"
        "Score Checklist A and Checklist B using the rubric and return ONLY the JSON object."
    )


def resolve_position_swapped_winner(
    forward_winner: str,
    swapped_winner: str,
) -> str:
    """Resolve winner after swapping order (A=M1,B=M2) vs (A=M2,B=M1).

    Returns:
      - 'model_1' if both orders favour model_1
      - 'model_2' if both orders favour model_2
      - 'TIE' if both orders return TIE
      - 'INCONSISTENT_TIE' if the two orders disagree (position bias detected)
    """
    mapped_forward = {"A": "model_1", "B": "model_2", "TIE": "TIE"}[forward_winner]
    mapped_swapped = {"A": "model_2", "B": "model_1", "TIE": "TIE"}[swapped_winner]
    if mapped_forward == mapped_swapped:
        return mapped_forward
    return "INCONSISTENT_TIE"


def load_by_rank(path: Path) -> Dict[int, Dict[str, Any]]:
    rows: Dict[int, Dict[str, Any]] = {}
    if path.suffix.lower() == ".jsonl":
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            obj = json.loads(line)
            rows[int(obj["rank"])] = obj
    else:
        arr = json.loads(path.read_text(encoding="utf-8"))
        for idx, item in enumerate(arr, start=1):
            rows[idx] = {"rank": idx, "checklist": item, "cve_id_expected": item.get("cve_id", "")}
    return rows


def call_judge(
    base_url: str,
    model_id: str,
    user_prompt: str,
    schema: Dict[str, Any],
    max_tokens: int = 2048,
    timeout: int = 180,
) -> Tuple[JudgeVerdict | None, str, float]:
    payload = {
        "model": model_id,
        "messages": [
            {"role": "system", "content": JUDGE_SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.0,
        "seed": 42,
        "max_tokens": max_tokens,
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": "JudgeVerdict", "schema": schema},
        },
    }
    t0 = time.perf_counter()
    resp = requests.post(f"{base_url}/chat/completions", json=payload, timeout=timeout)
    latency = round(time.perf_counter() - t0, 3)
    resp.raise_for_status()
    raw = (resp.json()["choices"][0]["message"].get("content") or "").strip()
    try:
        return JudgeVerdict.model_validate_json(raw), raw, latency
    except ValidationError:
        return None, raw, latency


def print_human_check_reminder(sheet_path: Path) -> None:
    print("\n" + "=" * 76)
    print("REMINDER: HUMAN-JUDGE AGREEMENT CHECK (HAND-SCORE THESE EXACT 5 ALERTS)")
    print("=" * 76)
    for rank, desc in HUMAN_CHECK_RANKS:
        print(f"  [ ] Rank #{rank:02d}: {desc}")
    print(f"Worksheet saved to: {sheet_path}")
    print("=" * 76 + "\n")


def write_human_check_sheet(
    sheet_path: Path,
    model1_label: str,
    model2_label: str,
    results_by_rank: Dict[int, Dict[str, Any]],
) -> None:
    lines = [
        "# Human–Judge Agreement Check Worksheet (5 Alerts)",
        "",
        f"Models compared: **Model 1 = `{model1_label}`** vs **Model 2 = `{model2_label}`**",
        "",
        "Hand-score each alert below before looking at the judge verdict, then compare agreement:",
        "",
        "| Rank | Alert & Trap | Judge Winner (Swapped) | Human Winner (`M1`/`M2`/`TIE`) | Human Notes | Agree? (`Y`/`N`) |",
        "| :---: | :--- | :---: | :---: | :--- | :---: |",
    ]
    for rank, desc in HUMAN_CHECK_RANKS:
        j_win = results_by_rank.get(rank, {}).get("resolved_winner", "PENDING")
        lines.append(f"| #{rank} | {desc} | `{j_win}` | _____ | _____ | ___ |")
    sheet_path.parent.mkdir(parents=True, exist_ok=True)
    sheet_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description="Blind position-swapped Qwen3.8-27B-FP8 LLM-as-a-Judge.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8005/v1")
    parser.add_argument("--model-id", default="Qwen/Qwen3.8-27B-FP8")
    parser.add_argument("--model1", type=Path, default=REPO_ROOT / "outputs/checklists_graphrag_llama32_3b.jsonl")
    parser.add_argument("--model1-label", default="Llama-3.2-3B-Instruct")
    parser.add_argument("--model2", type=Path, default=REPO_ROOT / "outputs/checklists_qwen38_27b_graphrag.jsonl")
    parser.add_argument("--model2-label", default="Qwen3.8-27B-FP8")
    parser.add_argument("--output", type=Path, default=REPO_ROOT / "outputs/judge_qwen27b_pairwise.jsonl")
    parser.add_argument("--summary-output", type=Path, default=REPO_ROOT / "outputs/judge_qwen27b_summary.json")
    parser.add_argument("--human-sheet", type=Path, default=REPO_ROOT / "outputs/judge_human_check_5alerts.md")
    parser.add_argument("--limit", type=int, default=15)
    parser.add_argument(
        "--workers",
        type=int,
        default=16,
        help="Concurrent stateless judge requests (default: 16; use 30 to run all 15x2 swapped calls at once).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Print the 5-alert reminder and generate worksheet without calling vLLM.")
    parser.add_argument(
        "--compute-agreement",
        type=Path,
        default=None,
        help="Parse a completed human-check markdown sheet and print % agreement + Cohen's Kappa.",
    )
    args = parser.parse_args()

    if args.compute_agreement is not None:
        human_labels, judge_labels = parse_human_check_sheet(args.compute_agreement)
        print(json.dumps(compute_human_judge_agreement(human_labels, judge_labels), indent=2))
        return 0

    m1_by_rank = load_by_rank(args.model1)
    m2_by_rank = load_by_rank(args.model2)

    if args.dry_run:
        write_human_check_sheet(args.human_sheet, args.model1_label, args.model2_label, {})
        print_human_check_reminder(args.human_sheet)
        return 0

    schema = JudgeVerdict.model_json_schema()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    ranks = sorted(set(m1_by_rank) & set(m2_by_rank))[: args.limit]

    wins = {"model_1": 0, "model_2": 0, "TIE": 0, "INCONSISTENT_TIE": 0, "INVALID": 0}
    results_by_rank: Dict[int, Dict[str, Any]] = {}

    # Build 2 stateless, anonymised requests per alert (forward + swapped) and run concurrently
    tasks: List[Tuple[int, str, str]] = []
    for rank in ranks:
        r1 = m1_by_rank[rank]
        r2 = m2_by_rank[rank]
        ctx = r1.get("context_block") or r2.get("context_block") or ""
        chk1 = r1["checklist"]
        chk2 = r2["checklist"]
        tasks.append((rank, "forward", build_judge_user_prompt(ctx, chk1, chk2)))
        tasks.append((rank, "swapped", build_judge_user_prompt(ctx, chk2, chk1)))

    raw_results: Dict[Tuple[int, str], Tuple[JudgeVerdict | None, str, float]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        fut_map = {
            pool.submit(call_judge, args.base_url, args.model_id, prompt, schema): (rank, order)
            for rank, order, prompt in tasks
        }
        for fut in concurrent.futures.as_completed(fut_map):
            key = fut_map[fut]
            raw_results[key] = fut.result()

    with args.output.open("w", encoding="utf-8") as fh:
        for rank in ranks:
            r1 = m1_by_rank[rank]
            chk1 = r1["checklist"]
            v_fwd, raw_fwd, lat_fwd = raw_results[(rank, "forward")]
            v_swp, raw_swp, lat_swp = raw_results[(rank, "swapped")]

            if v_fwd is None or v_swp is None:
                resolved = "INVALID"
            else:
                resolved = resolve_position_swapped_winner(v_fwd.winner, v_swp.winner)

            wins[resolved] = wins.get(resolved, 0) + 1
            rec = {
                "rank": rank,
                "cve_id": r1.get("cve_id_expected", chk1.get("cve_id", "")),
                "model_1": args.model1_label,
                "model_2": args.model2_label,
                "resolved_winner": resolved,
                "forward": v_fwd.model_dump() if v_fwd else {"raw": raw_fwd},
                "swapped": v_swp.model_dump() if v_swp else {"raw": raw_swp},
                "latency_forward_s": lat_fwd,
                "latency_swapped_s": lat_swp,
            }
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            results_by_rank[rank] = rec
            print(f"[Rank #{rank:02d}] {rec['cve_id']} -> {resolved} (fwd={v_fwd.winner if v_fwd else 'ERR'}, swp={v_swp.winner if v_swp else 'ERR'})")

    summary = {
        "judge_model": args.model_id,
        "model_1": args.model1_label,
        "model_2": args.model2_label,
        "total_alerts": len(ranks),
        "wins": wins,
        "human_check_ranks": [r for r, _ in HUMAN_CHECK_RANKS],
    }
    args.summary_output.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    write_human_check_sheet(args.human_sheet, args.model1_label, args.model2_label, results_by_rank)
    print(json.dumps(summary, indent=2))
    print_human_check_reminder(args.human_sheet)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
