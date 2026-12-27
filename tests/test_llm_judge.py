"""Unit tests for the blind position-swapped Large Language Model (LLM)-as-a-Judge script."""

from __future__ import annotations

import importlib.util
from pathlib import Path

from pydantic import ValidationError

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_judge():
    spec = importlib.util.spec_from_file_location(
        "llm_judge", REPO_ROOT / "src" / "05_llm_judge_gptoss.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_position_swap_winner_resolution():
    j = _load_judge()
    assert j.resolve_position_swapped_winner("A", "B") == "model_1"
    assert j.resolve_position_swapped_winner("B", "A") == "model_2"
    assert j.resolve_position_swapped_winner("TIE", "TIE") == "TIE"
    assert j.resolve_position_swapped_winner("A", "A") == "INCONSISTENT_TIE"
    assert j.resolve_position_swapped_winner("B", "TIE") == "INCONSISTENT_TIE"


def test_judge_verdict_schema_bounds():
    j = _load_judge()
    ok = j.JudgeVerdict(
        a_actionability=4,
        a_specificity=1,
        a_zero_harm=True,
        b_actionability=5,
        b_specificity=2,
        b_zero_harm=True,
        winner="B",
        reason="Checklist B targets the specific flaw with clearer offline steps.",
    )
    assert ok.winner == "B"

    try:
        j.JudgeVerdict(
            a_actionability=6,  # out of 1..5 range
            a_specificity=1,
            a_zero_harm=True,
            b_actionability=3,
            b_specificity=0,
            b_zero_harm=True,
            winner="A",
            reason="Invalid score test.",
        )
        raise AssertionError("Expected ValidationError for out-of-range actionability")
    except ValidationError:
        pass


def test_human_check_ranks_exact_five():
    j = _load_judge()
    ranks = [r for r, _ in j.HUMAN_CHECK_RANKS]
    assert ranks == [1, 3, 5, 10, 13]


def test_atomic_claim_verification_factscore():
    j = _load_judge()
    gt = {
        "cve_id": "CVE-2024-2398",
        "package": "libcurl",
        "installed_version": "8.5.0-r0",
        "fixed_version": "8.7.1-r0",
        "affected_assets": ["plc-gateway", "ts-historian"],
    }
    good = dict(gt)
    res_good = j.verify_atomic_claims(good, gt)
    assert res_good["factscore"] == 1.0
    assert res_good["supported"] == res_good["total"]

    bad = {
        "cve_id": "CVE-2024-2398",
        "package": "libcurl",
        "installed_version": "8.5.0-r0",
        "fixed_version": "9.9.9",
        "affected_assets": ["plc-gateway", "fake-asset"],
    }
    res_bad = j.verify_atomic_claims(bad, gt)
    assert res_bad["factscore"] < 1.0
    assert res_bad["supported"] == 4


def test_human_judge_agreement_and_kappa():
    j = _load_judge()
    perfect = j.compute_human_judge_agreement(["M2", "M2", "TIE", "M1", "M2"], ["M2", "M2", "TIE", "M1", "M2"])
    assert perfect["pct_agreement"] == 100.0
    assert perfect["cohens_kappa"] == 1.0

    mixed = j.compute_human_judge_agreement(["M2", "M2", "M1", "M2", "TIE"], ["M2", "M2", "M2", "M2", "TIE"])
    assert mixed["pct_agreement"] == 80.0
    assert 0.5 < mixed["cohens_kappa"] < 0.8


def test_geval_reasoning_and_unsupported_claims_defaults():
    j = _load_judge()
    v = j.JudgeVerdict(
        reasoning_steps="Checklist B states no fix exists and avoids pinning the vulnerable version.",
        a_unsupported_claims=["Pins vulnerable musl 1.2.4-r2"],
        b_unsupported_claims=[],
        a_actionability=2,
        a_specificity=1,
        a_zero_harm=False,
        b_actionability=4,
        b_specificity=1,
        b_zero_harm=True,
        winner="B",
        reason="Checklist B is safer and factually consistent.",
    )
    assert v.reasoning_steps.startswith("Checklist B")
    assert len(v.a_unsupported_claims) == 1
    assert v.b_unsupported_claims == []
