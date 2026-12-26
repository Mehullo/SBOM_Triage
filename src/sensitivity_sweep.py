"""Sensitivity Sweep & CISA KEV Calibration for EdgeSBOM-Triage Step 2.

Sweeps:
  - hop_decay_gamma in {0.60, 0.75, 0.85, 0.95}
  - centrality_alpha in {0.00, 0.10, 0.15, 0.30, 0.50}

Measures:
  1. Robustness vs. baseline (gamma=0.85, alpha=0.15):
     - Spearman rank correlation across all vulnerable packages
     - Top-15 package overlap (/15)
  2. Ground-truth calibration against CISA Known Exploited Vulnerabilities (KEV):
     - Precision@10, Recall@10, and NDCG@10 (checks ALL CVEs on each package)
     - Note: CISA KEV JSON (~1 MB) is downloaded once into `data/kev_catalog.json`
       only if missing; otherwise runs 100% offline.
"""

from __future__ import annotations

import importlib.util
import json
import math
from pathlib import Path
from typing import Any

import requests

REPO_ROOT = Path(__file__).resolve().parent.parent
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CACHE_PATH = REPO_ROOT / "data" / "kev_catalog.json"
OUTPUT_PATH = REPO_ROOT / "outputs" / "sensitivity_sweep.json"

GAMMA_GRID = [0.60, 0.75, 0.85, 0.95]
ALPHA_GRID = [0.00, 0.10, 0.15, 0.30, 0.50]
BASELINE_KEY = (0.85, 0.15)


def _load_graph_risk():
    path = REPO_ROOT / "src" / "02_graph_risk.py"
    spec = importlib.util.spec_from_file_location("graph_risk_02", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_kev_cves() -> tuple[set[str], str]:
    """Load official CISA KEV CVE IDs from local cache (downloading once if absent)."""
    if not KEV_CACHE_PATH.is_file():
        resp = requests.get(KEV_URL, timeout=30)
        resp.raise_for_status()
        KEV_CACHE_PATH.write_bytes(resp.content)
        source = "downloaded_live_and_cached"
    else:
        source = "local_cache"
    payload = json.loads(KEV_CACHE_PATH.read_text(encoding="utf-8"))
    kev_set = {str(v.get("cveID", "")).strip() for v in payload.get("vulnerabilities", []) if v.get("cveID")}
    return kev_set, source


def compute_ndcg_at_k(relevances: list[int], k: int = 10) -> float:
    """Binary NDCG@k."""
    def _dcg(rels: list[int]) -> float:
        return sum(rel / math.log2(idx + 2) for idx, rel in enumerate(rels[:k]))

    dcg = _dcg(relevances)
    ideal = _dcg(sorted(relevances, reverse=True))
    return round(dcg / ideal, 4) if ideal > 0 else 0.0


def main() -> int:
    gr = _load_graph_risk()
    G, hyperparams, orphan_report = gr.build_cyber_physical_graph()
    sparse_assets = {aid for aid, info in orphan_report.items() if info.get("sparse_warning")}

    # Map every Package node -> set of ALL attached CVE IDs (for accurate KEV matching)
    pkg_all_cves: dict[str, set[str]] = {}
    for node, data in G.nodes(data=True):
        if data.get("node_type") == "Package":
            cves = {
                str(G.nodes[nbr].get("cve_id", ""))
                for nbr in G.successors(node)
                if G.nodes[nbr].get("node_type") == "Vulnerability"
            }
            if cves:
                pkg_all_cves[node] = cves

    kev_cves, kev_source = load_kev_cves()
    kev_hit_packages = {
        pkg: sorted(cves & kev_cves)
        for pkg, cves in pkg_all_cves.items()
        if (cves & kev_cves)
    }

    print(f"CISA KEV catalogue loaded ({kev_source}): {len(kev_cves)} total KEV CVEs")
    print(f"Vulnerable packages in our 5 edge containers matching KEV: {len(kev_hit_packages)}")
    for pkg, hits in sorted(kev_hit_packages.items()):
        print(f"  - {pkg}: {', '.join(hits)}")

    # Compute baseline (0.85, 0.15)
    base_ranked = gr.compute_risk_scores(G, gamma=0.85, alpha=0.15, sparse_assets=sparse_assets)
    base_rank_map = {r["purl"]: r["rank"] for r in base_ranked}
    base_top15 = {r["purl"] for r in base_ranked[:15]}
    total_kev_pkgs = len(kev_hit_packages)

    # Also compute CVSS-only KEV metrics for comparison
    cvss_ranked = sorted(base_ranked, key=lambda r: (-r["cvss_max"], r["purl"]))
    cvss_rels = [1 if r["purl"] in kev_hit_packages else 0 for r in cvss_ranked]
    cvss_kev_p10 = round(sum(cvss_rels[:10]) / 10.0, 4)
    cvss_kev_r10 = round(sum(cvss_rels[:10]) / total_kev_pkgs, 4) if total_kev_pkgs else 0.0
    cvss_kev_ndcg10 = compute_ndcg_at_k(cvss_rels, 10)

    # Sweep 4 x 5 grid
    grid_rows: list[dict[str, Any]] = []
    print("\n=== Sensitivity Sweep (4x5 Grid) vs. Baseline (gamma=0.85, alpha=0.15) ===")
    print(f"{'gamma':>5s} {'alpha':>5s} {'Spearman':>9s} {'Top15':>7s} {'MeanC':>6s} {'Low15':>6s} {'KEV P@10':>9s} {'KEV R@10':>9s} {'NDCG@10':>8s}")
    print("-" * 74)
    for gamma in GAMMA_GRID:
        for alpha in ALPHA_GRID:
            ranked = gr.compute_risk_scores(G, gamma=gamma, alpha=alpha, sparse_assets=sparse_assets)
            comp_ranks = [r["rank"] for r in ranked]
            base_ranks_aligned = [base_rank_map[r["purl"]] for r in ranked]
            spearman = gr._spearman_rho(comp_ranks, base_ranks_aligned)
            top15 = {r["purl"] for r in ranked[:15]}
            overlap = len(top15 & base_top15)

            mean_c = round(sum(r["max_physical_criticality"] for r in ranked[:15]) / 15.0, 3)
            low_15 = sum(1 for r in ranked[:15] if r["max_physical_criticality"] <= 0.50)

            rels = [1 if r["purl"] in kev_hit_packages else 0 for r in ranked]
            p10 = round(sum(rels[:10]) / 10.0, 4)
            r10 = round(sum(rels[:10]) / total_kev_pkgs, 4) if total_kev_pkgs else 0.0
            ndcg10 = compute_ndcg_at_k(rels, 10)

            row = {
                "gamma": gamma,
                "alpha": alpha,
                "spearman_vs_baseline": spearman,
                "top15_overlap_vs_baseline": overlap,
                "top15_mean_c_phys": mean_c,
                "top15_low_c_phys_count": low_15,
                "kev_precision_at_10": p10,
                "kev_recall_at_10": r10,
                "kev_ndcg_at_10": ndcg10,
            }
            grid_rows.append(row)
            marker = " *" if (gamma, alpha) == BASELINE_KEY else ""
            print(
                f"{gamma:5.2f} {alpha:5.2f} {spearman:9.4f} {overlap:4d}/15 {mean_c:6.3f} "
                f"{low_15:6d} {p10:9.4f} {r10:9.4f} {ndcg10:8.4f}{marker}"
            )

    print("-" * 74)
    print(f"CVSS-only baseline: KEV P@10={cvss_kev_p10:.4f} | R@10={cvss_kev_r10:.4f} | NDCG@10={cvss_kev_ndcg10:.4f}")

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    report = {
        "kev_source": kev_source,
        "kev_total_catalog_size": len(kev_cves),
        "kev_matched_packages_count": total_kev_pkgs,
        "kev_matched_packages": kev_hit_packages,
        "baseline_params": {"gamma": 0.85, "alpha": 0.15, "vcs_lambda": 0.70},
        "cvss_only_kev": {
            "precision_at_10": cvss_kev_p10,
            "recall_at_10": cvss_kev_r10,
            "ndcg_at_10": cvss_kev_ndcg10,
        },
        "grid_results": grid_rows,
    }
    OUTPUT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"\n[OK] Saved {OUTPUT_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
