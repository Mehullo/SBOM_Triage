"""Test how far my ranking and model scores can be trusted. Runs offline on saved results.

It checks: (1) where known-exploited packages land, (2) what each part of my score does,
(3) what happens if my hand-picked machine weights are wrong, and (4) how certain the
model pass rates are with only 15 alerts.
"""

from __future__ import annotations

import importlib.util
import json
import math
import random
from pathlib import Path

import networkx as nx

REPO = Path(__file__).resolve().parent.parent
OUT = REPO / "outputs" / "robustness_check.json"
MODELS = ["qwen38_27b", "llama32_3b", "qwen35_9b", "gptoss120b", "gemma4"]
DRAWS, SEED = 1000, 42


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, REPO / "src" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _json(path: str):
    return json.loads((REPO / path).read_text(encoding="utf-8"))


def wilson(k: int, n: int, z: float = 1.96) -> list[float]:
    """95% Wilson confidence interval for k passes out of n, in percent."""
    p, d = k / n, 1 + z * z / n
    centre, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return [round(100 * (centre - half) / d, 1), round(100 * (centre + half) / d, 1)]


def paired_p(a: list[bool], b: list[bool]) -> float:
    """Exact two-sided McNemar test on the same alerts."""
    first = sum(x and not y for x, y in zip(a, b))
    n = first + sum(y and not x for x, y in zip(a, b))
    tail = sum(math.comb(n, i) for i in range(min(first, n - first) + 1)) / 2**n
    return round(min(1.0, 2 * tail), 4)


def ranking_checks() -> dict:
    gr = _load("02_graph_risk")
    G = nx.node_link_graph(_json("outputs/cyber_physical_graph.json")["graph"], edges="links")
    for _, _, d in G.edges(data=True):
        if isinstance(d.get("containers"), list):
            d["containers"] = set(d["containers"])
    risks = gr.compute_risk_scores(G)
    weights = {d["asset_id"]: d["c_phys"] for _, d in G.nodes(data=True) if d.get("node_type") == "Asset"}
    hops = {}
    for r in risks:
        found, _ = gr.reverse_bfs_to_assets(G, r["purl"])
        hops[r["purl"]] = {G.nodes[a]["asset_id"]: h for a, h in found.items()}

    def rank(w: dict, gamma: float = 0.85, links: bool = True) -> list[dict]:
        def score(r: dict) -> float:
            reach = sum(w[a] * gamma**h for a, h in hops[r["purl"]].items())
            return round(r["cvss_max"] / 10 * reach * (r["centrality_multiplier"] if links else 1), 4)
        return sorted(risks, key=lambda r: (-score(r), -r["cvss_max"], -r["max_physical_criticality"], r["purl"]))

    assert [r["purl"] for r in rank(weights)] == [r["purl"] for r in risks], "quick ranking must equal the real one"
    top = {r["purl"] for r in risks[:15]}

    def same(order: list[dict]) -> int:
        return len(top & {r["purl"] for r in order[:15]})

    kev = _json("outputs/sensitivity_sweep.json")["kev_matched_packages"]
    rng, wrong = random.Random(SEED), []
    for error in (0.1, 0.2, 0.3, 0.5):
        kept = sorted(same(rank({a: min(1.0, v * (1 + rng.uniform(-error, error))) for a, v in weights.items()}))
                      for _ in range(DRAWS))
        wrong.append({"weight_error_pct": round(error * 100), "median": kept[DRAWS // 2],
                      "p5": kept[DRAWS // 20], "p95": kept[DRAWS * 19 // 20], "min": kept[0]})
    return {
        "total_packages": len(risks),
        "known_exploited": [
            {"package": r["package"], "machines": r["affected_assets"], "cves": kev[r["purl"]],
             "my_rank": r["rank"], "severity_rank": r["cvss_rank"], "vcs_rank": r["vcs_rank"]}
            for r in risks if r["purl"] in kev],
        "top15_kept_without": {
            "machine_weights": same(rank(dict.fromkeys(weights, 1.0))),
            "distance": same(rank(weights, gamma=1.0)),
            "package_links": same(rank(weights, links=False))},
        "top15_kept_if_weights_wrong": wrong,
    }


def model_checks() -> dict:
    eh = _load("04_eval_harness")
    risks = _json("outputs/prioritized_risks.json")["top_15_risks"]
    aliases = eh.build_asset_alias_map(REPO / "data" / "asset_profiles.json")
    passed, failed = {}, {}
    for key in MODELS:
        lines = (REPO / f"outputs/v3/checklists_{key}.jsonl").read_text(encoding="utf-8").splitlines()
        rows = eh.evaluate_record_set(records=[json.loads(x) for x in lines], risks=risks, mode="improved",
                                      alias_map=aliases)["per_cve_breakdown"]
        passed[key] = [bool(r["operator_ready"]) for r in rows]
        failed[key] = [r["operator_ready_failed_gates"] for r in rows]
    return {
        "has_fix": [r["fixed_version"] != "NO_FIX_AVAILABLE" for r in risks],
        "models": {k: {"passed": v, "failed_checks": failed[k], "count": sum(v), "ci95_pct": wilson(sum(v), 15),
                       "p_vs_27b": paired_p(passed["qwen38_27b"], v)} for k, v in passed.items()},
        "judge_agreement_ci95_pct": wilson(18, 20),
    }


if __name__ == "__main__":
    assert wilson(5, 10) == [23.7, 76.3] and paired_p([True] * 5, [False] * 5) == 0.0625
    report = {"seed": SEED, "draws": DRAWS, "ranking": ranking_checks(), "model_scores": model_checks()}
    OUT.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"[OK] Wrote {OUT}")
