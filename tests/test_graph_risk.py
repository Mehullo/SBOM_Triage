"""Pytest unit tests for `src/02_graph_risk.py`.

Verifies the four mathematical and edge-case guarantees required in Step 2:
  (a) Hop-decay monotonicity (closer dependencies outrank deeper transitive ones)
  (b) Hub-centrality boost (higher in-degree shared libraries outrank leaf libraries)
  (c) PLC asset outranking HMI asset at equal CVSS
  (d) Zero-vulnerability handling (clean empty ranking, no exceptions)
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import networkx as nx

# Load `src/02_graph_risk.py` despite leading digits in filename
_MOD_PATH = Path(__file__).resolve().parent.parent / "src" / "02_graph_risk.py"
_SPEC = importlib.util.spec_from_file_location("graph_risk_02", _MOD_PATH)
assert _SPEC is not None and _SPEC.loader is not None
graph_risk = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(graph_risk)


def _add_asset(G: nx.DiGraph, asset_id: str, c_phys: float) -> str:
    node = f"asset:{asset_id}"
    G.add_node(node, node_type="Asset", asset_id=asset_id, c_phys=c_phys)
    return node


def _add_pkg(G: nx.DiGraph, purl: str, name: str, version: str = "1.0.0") -> str:
    G.add_node(purl, node_type="Package", purl=purl, name=name, version=version, ecosystem="test")
    return purl


def _add_vuln(G: nx.DiGraph, cve_id: str, cvss: float) -> str:
    node = f"vuln:{cve_id}"
    G.add_node(
        node,
        node_type="Vulnerability",
        cve_id=cve_id,
        severity="Critical" if cvss >= 9.0 else "High",
        cvss=cvss,
    )
    return node


def test_hop_decay_monotonicity() -> None:
    """(a) A 1-hop direct dependency must strictly outrank a 3-hop transitive one at equal CVSS."""
    G = nx.DiGraph()
    plc = _add_asset(G, "plc-gateway", 1.00)

    p_direct = _add_pkg(G, "pkg:test/direct@1.0", "direct")
    p_mid1 = _add_pkg(G, "pkg:test/mid1@1.0", "mid1")
    p_mid2 = _add_pkg(G, "pkg:test/mid2@1.0", "mid2")
    p_deep = _add_pkg(G, "pkg:test/deep@1.0", "deep")

    # Asset -> direct (hop 1)
    G.add_edge(plc, p_direct, edge_type="RUNS")
    # Asset -> mid1 -> mid2 -> deep (hop 3)
    G.add_edge(plc, p_mid1, edge_type="RUNS")
    G.add_edge(p_mid1, p_mid2, edge_type="DEPENDS_ON")
    G.add_edge(p_mid2, p_deep, edge_type="DEPENDS_ON")

    v1 = _add_vuln(G, "CVE-2026-0001", 8.5)
    v2 = _add_vuln(G, "CVE-2026-0002", 8.5)
    G.add_edge(p_direct, v1, edge_type="HAS_VULN")
    G.add_edge(p_deep, v2, edge_type="HAS_VULN")

    ranked = graph_risk.compute_risk_scores(G, gamma=0.85, alpha=0.15)
    scores = {r["package"]: r for r in ranked}

    assert scores["direct"]["min_hop_distance"] == 1
    assert scores["deep"]["min_hop_distance"] == 3
    assert scores["direct"]["propagated_risk_score"] > scores["deep"]["propagated_risk_score"]
    assert ranked[0]["package"] == "direct"


def test_hub_centrality_boost() -> None:
    """(b) A shared hub package with higher in-degree must strictly outrank a leaf package."""
    G = nx.DiGraph()
    plc = _add_asset(G, "plc-gateway", 1.00)

    # Four parents all depend on `openssl-hub` (hop 2, in_degree=4)
    p_hub = _add_pkg(G, "pkg:test/openssl-hub@1.0", "openssl-hub")
    for i in range(4):
        parent = _add_pkg(G, f"pkg:test/parent{i}@1.0", f"parent{i}")
        G.add_edge(plc, parent, edge_type="RUNS")
        G.add_edge(parent, p_hub, edge_type="DEPENDS_ON")

    # One parent depends on `leaf-lib` (hop 2, in_degree=1)
    p_single_parent = _add_pkg(G, "pkg:test/solo@1.0", "solo")
    p_leaf = _add_pkg(G, "pkg:test/leaf-lib@1.0", "leaf-lib")
    G.add_edge(plc, p_single_parent, edge_type="RUNS")
    G.add_edge(p_single_parent, p_leaf, edge_type="DEPENDS_ON")

    v_hub = _add_vuln(G, "CVE-2026-1001", 8.0)
    v_leaf = _add_vuln(G, "CVE-2026-1002", 8.0)
    G.add_edge(p_hub, v_hub, edge_type="HAS_VULN")
    G.add_edge(p_leaf, v_leaf, edge_type="HAS_VULN")

    ranked = graph_risk.compute_risk_scores(G, gamma=0.85, alpha=0.15)
    scores = {r["package"]: r for r in ranked}

    assert scores["openssl-hub"]["in_degree"] == 4
    assert scores["leaf-lib"]["in_degree"] == 1
    assert scores["openssl-hub"]["propagated_risk_score"] > scores["leaf-lib"]["propagated_risk_score"]
    assert ranked[0]["package"] == "openssl-hub"


def test_plc_outranks_hmi_at_equal_cvss() -> None:
    """(c) A PLC-reachable CVE (C_phys=1.00) must outrank an HMI-only CVE (C_phys=0.40) at equal CVSS."""
    G = nx.DiGraph()
    plc = _add_asset(G, "plc-gateway", 1.00)
    hmi = _add_asset(G, "shopfloor-hmi", 0.40)

    p_plc = _add_pkg(G, "pkg:test/modbus-bridge@2.0", "modbus-bridge")
    p_hmi = _add_pkg(G, "pkg:test/chart-widget@2.0", "chart-widget")
    G.add_edge(plc, p_plc, edge_type="RUNS")
    G.add_edge(hmi, p_hmi, edge_type="RUNS")

    v_plc = _add_vuln(G, "CVE-2026-9001", 9.8)
    v_hmi = _add_vuln(G, "CVE-2026-9002", 9.8)
    G.add_edge(p_plc, v_plc, edge_type="HAS_VULN")
    G.add_edge(p_hmi, v_hmi, edge_type="HAS_VULN")

    ranked = graph_risk.compute_risk_scores(G, gamma=0.85, alpha=0.15)
    assert len(ranked) == 2
    assert ranked[0]["package"] == "modbus-bridge"
    assert ranked[0]["affected_assets"] == ["plc-gateway"]
    assert ranked[1]["package"] == "chart-widget"
    assert ranked[0]["propagated_risk_score"] > ranked[1]["propagated_risk_score"]


def test_zero_vulnerability_handling() -> None:
    """(d) A clean graph with zero vulnerabilities returns an empty ranking and valid baseline stats."""
    G = nx.DiGraph()
    plc = _add_asset(G, "plc-gateway", 1.00)
    pkg = _add_pkg(G, "pkg:test/clean-lib@1.0", "clean-lib")
    G.add_edge(plc, pkg, edge_type="RUNS")

    ranked = graph_risk.compute_risk_scores(G, gamma=0.85, alpha=0.15)
    baseline = graph_risk.compare_vs_cvss_baseline(ranked, top_k=15)

    assert ranked == []
    assert baseline["total_vulnerable_packages"] == 0
    assert baseline["alert_fatigue_reduction_pct"] == 0.0


def test_no_cross_container_version_bleed() -> None:
    """(e) Shared parent library must not leak pkg@1.0 from HMI into PLC (which only runs pkg@2.0)."""
    G = nx.DiGraph()
    plc = _add_asset(G, "plc-gateway", 1.00)
    hmi = _add_asset(G, "shopfloor-hmi", 0.40)

    shared_parent = _add_pkg(G, "pkg:test/libc-utils@0.7", "libc-utils", "0.7")
    G.nodes[shared_parent]["containers"] = ["plc-gateway", "shopfloor-hmi"]

    p_old = _add_pkg(G, "pkg:test/musl-utils@1.0", "musl-utils", "1.0")
    G.nodes[p_old]["containers"] = ["shopfloor-hmi"]

    p_new = _add_pkg(G, "pkg:test/musl-utils@2.0", "musl-utils", "2.0")
    G.nodes[p_new]["containers"] = ["plc-gateway"]

    G.add_edge(plc, shared_parent, edge_type="RUNS", containers={"plc-gateway"})
    G.add_edge(hmi, shared_parent, edge_type="RUNS", containers={"shopfloor-hmi"})
    G.add_edge(shared_parent, p_old, edge_type="DEPENDS_ON", containers={"shopfloor-hmi"})
    G.add_edge(shared_parent, p_new, edge_type="DEPENDS_ON", containers={"plc-gateway"})

    v_same = _add_vuln(G, "CVE-2026-40200", 8.1)
    G.add_edge(p_old, v_same, edge_type="HAS_VULN")
    G.add_edge(p_new, v_same, edge_type="HAS_VULN")

    ranked = graph_risk.compute_risk_scores(G, gamma=0.85, alpha=0.15)
    by_ver = {r["installed_version"]: r for r in ranked}

    assert by_ver["1.0"]["affected_assets"] == ["shopfloor-hmi"]
    assert by_ver["2.0"]["affected_assets"] == ["plc-gateway"]
    assert by_ver["2.0"]["propagated_risk_score"] > by_ver["1.0"]["propagated_risk_score"]


def test_orphan_ratio_flags_sparse_graph() -> None:
    """(f) Open-World Orphan Ratio rho(S) > 0.5 flags sparse SBOM graphs as untrustworthy."""
    sparse = nx.DiGraph()
    sparse.add_nodes_from(["a", "b", "c", "d"])
    sparse.add_edge("a", "b")  # 2 connected, 2 orphans -> rho = 0.50 (borderline ok)
    res_ok = graph_risk.compute_orphan_ratio(sparse, threshold=0.5)
    assert res_ok["orphan_ratio"] == 0.5
    assert res_ok["sparse_warning"] is False

    sparse.add_node("e")  # 3 orphans / 5 nodes -> rho = 0.60 > 0.50
    res_sparse = graph_risk.compute_orphan_ratio(sparse, threshold=0.5)
    assert res_sparse["orphan_ratio"] == 0.6
    assert res_sparse["sparse_warning"] is True
    assert res_sparse["trust_status"] == "sparse_unknown"


def test_vcs_betweenness_and_ssvc_buckets() -> None:
    """(g) DG-VCP VCS scores stay bounded in [0, 1], boost bridge nodes, and map SSVC buckets."""
    G = nx.DiGraph()
    plc = _add_asset(G, "plc-gateway", 1.00)
    bridge = _add_pkg(G, "pkg:test/bridge@1.0", "bridge")
    leaf = _add_pkg(G, "pkg:test/leaf@1.0", "leaf")

    G.add_edge(plc, bridge, edge_type="RUNS")
    G.add_edge(bridge, leaf, edge_type="DEPENDS_ON")
    G.add_edge(bridge, _add_vuln(G, "CVE-2026-2001", 8.0), edge_type="HAS_VULN", fixed_version="1.1")
    G.add_edge(leaf, _add_vuln(G, "CVE-2026-2002", 8.0), edge_type="HAS_VULN", fixed_version="NO_FIX_AVAILABLE")

    ranked = graph_risk.compute_risk_scores(G, gamma=0.85, alpha=0.15, vcs_lambda=0.7)
    by_pkg = {r["package"]: r for r in ranked}

    assert 0.0 <= by_pkg["bridge"]["vcs_score"] <= 1.0
    assert 0.0 <= by_pkg["leaf"]["vcs_score"] <= 1.0
    assert by_pkg["bridge"]["betweenness_norm"] > by_pkg["leaf"]["betweenness_norm"]
    assert by_pkg["bridge"]["vcs_score"] > by_pkg["leaf"]["vcs_score"]
    assert by_pkg["bridge"]["ssvc_bucket"] == "Act"
    assert by_pkg["leaf"]["ssvc_bucket"] == "Attend"


def test_sparse_sbom_conservative_hop_and_ssvc_floor() -> None:
    """(h) Sparse SBOM assets use conservative d_eff=1, warning metadata, and SSVC Attend floor."""
    G = nx.DiGraph()
    plc = _add_asset(G, "plc-gateway", 1.00)
    p_mid1 = _add_pkg(G, "pkg:test/mid1@1.0", "mid1")
    p_mid2 = _add_pkg(G, "pkg:test/mid2@1.0", "mid2")
    p_deep = _add_pkg(G, "pkg:test/deep@1.0", "deep")

    G.add_edge(plc, p_mid1, edge_type="RUNS")
    G.add_edge(p_mid1, p_mid2, edge_type="DEPENDS_ON")
    G.add_edge(p_mid2, p_deep, edge_type="DEPENDS_ON")
    G.add_edge(p_deep, _add_vuln(G, "CVE-2026-3001", 8.0), edge_type="HAS_VULN", fixed_version="NO_FIX_AVAILABLE")

    normal = graph_risk.compute_risk_scores(G, gamma=0.85, alpha=0.15, sparse_assets=set())[0]
    sparse = graph_risk.compute_risk_scores(G, gamma=0.85, alpha=0.15, sparse_assets={"plc-gateway"})[0]

    assert normal["min_hop_distance"] == 3
    assert normal["effective_min_hop"] == 3
    assert normal["reachability_confidence"] == "HIGH_DECLARED_GRAPH"
    assert sparse["effective_min_hop"] == 1
    assert sparse["reachability_confidence"] == "LOW_SPARSE_SBOM"
    assert sparse["sparse_assets"] == ["plc-gateway"]
    assert "Incomplete SBOM" in sparse["operator_warning"]
    assert sparse["propagated_risk_score"] > normal["propagated_risk_score"]
    # Option B SSVC floor check for low-criticality sparse asset with CVSS >= 7.0
    assert graph_risk.assign_ssvc_bucket(7.5, 0.40, "NO_FIX_AVAILABLE", in_sparse_asset=True) == "Attend"


def test_orphan_packages_attached_with_fallback_edge_source(tmp_path: Path) -> None:
    """(i) Orphan packages without dependencies are logged in rho(S) and linked via fallback_container_membership."""
    import json

    sbom_dir = tmp_path / "sboms"
    vuln_dir = tmp_path / "vulns"
    sbom_dir.mkdir()
    vuln_dir.mkdir()

    assets_path = tmp_path / "asset_profiles.json"
    assets_path.write_text(
        json.dumps(
            {
                "assets": [
                    {
                        "asset_id": "plc-gateway",
                        "role": "PLC Gateway",
                        "image": "example/plc:1.0",
                        "c_phys": 1.0,
                        "criticality_tier": "L1-L2",
                        "sbom_filename": "plc.json",
                        "vuln_filename": "plc_vulns.json",
                    }
                ],
                "scoring_hyperparameters": {
                    "hop_decay_gamma": 0.85,
                    "centrality_alpha": 0.15,
                    "vcs_lambda": 0.70,
                },
            }
        ),
        encoding="utf-8",
    )

    (sbom_dir / "plc.json").write_text(
        json.dumps(
            {
                "components": [
                    {"bom-ref": "r1", "name": "app", "version": "1.0", "purl": "pkg:npm/app@1.0"},
                    {"bom-ref": "d1", "name": "dep", "version": "1.0", "purl": "pkg:npm/dep@1.0"},
                    {"bom-ref": "o1", "name": "orphan-crit", "version": "1.0", "purl": "pkg:npm/orphan-crit@1.0"},
                ],
                "dependencies": [{"ref": "r1", "dependsOn": ["d1"]}],
            }
        ),
        encoding="utf-8",
    )
    (vuln_dir / "plc_vulns.json").write_text(
        json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {
                            "id": "CVE-2026-9999",
                            "severity": "Critical",
                            "cvss": [{"metrics": {"baseScore": 9.8}}],
                            "fix": {"versions": ["1.0.1"]},
                        },
                        "artifact": {
                            "name": "orphan-crit",
                            "version": "1.0",
                            "purl": "pkg:npm/orphan-crit@1.0",
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    G, _, orphan_report = graph_risk.build_cyber_physical_graph(assets_path, sbom_dir, vuln_dir)
    info = orphan_report["plc-gateway"]
    assert info["orphan_nodes"] == 1
    assert info["orphan_ratio"] == round(1 / 3, 4)
    assert info["fallback_edges_added"] == 1

    # Check edge_source provenance tags
    assert G["asset:plc-gateway"]["pkg:npm/orphan-crit@1.0"]["edge_source"] == "fallback_container_membership"
    assert G["asset:plc-gateway"]["pkg:npm/app@1.0"]["edge_source"] == "declared_root"
    assert G["pkg:npm/app@1.0"]["pkg:npm/dep@1.0"]["edge_source"] == "sbom_dependency"

    stats = graph_risk.compute_graph_stats(G)
    assert stats["edge_counts_by_source"]["fallback_container_membership"] == 1

    # Reverse BFS reaches the Asset and scores the critical bug > 0.0
    ranked = graph_risk.compute_risk_scores(G, gamma=0.85, alpha=0.15)
    assert len(ranked) == 1
    assert ranked[0]["package"] == "orphan-crit"
    assert ranked[0]["affected_assets"] == ["plc-gateway"]
    assert ranked[0]["propagated_risk_score"] > 0.0


def test_cvss_v3_preferred_and_missing_fix_normalised() -> None:
    """(j) Select highest CVSS v3.x (v2 only as fallback) and handle empty fix.versions safely."""
    # Even when v2 has a higher score (9.3), prefer highest v3.x (7.5 > 6.8)
    multi = {
        "severity": "High",
        "cvss": [
            {"version": "2.0", "metrics": {"baseScore": 9.3}},
            {"version": "3.1", "metrics": {"baseScore": 6.8}},
            {"version": "3.1", "metrics": {"baseScore": 7.5}},
        ],
        "fix": {"versions": []},
    }
    assert graph_risk._extract_cvss_score(multi) == 7.5
    assert graph_risk._extract_fixed_version(multi) == "NO_FIX_AVAILABLE"

    # Fall back to v2 only when no v3.x entry exists
    v2_only = {
        "severity": "Medium",
        "cvss": [{"version": "2.0", "metrics": {"baseScore": 5.0}}],
    }
    assert graph_risk._extract_cvss_score(v2_only) == 5.0
    assert graph_risk._extract_fixed_version(v2_only) == "NO_FIX_AVAILABLE"


def test_attach_vulnerabilities_matches_unique_pairs_and_missing_fix(tmp_path: Path) -> None:
    """(k) attach_vulnerabilities() deduplicates (package, cve_id) pairs and logs missing fixes."""
    import json

    G = nx.DiGraph()
    asset_node = _add_asset(G, "plc-gateway", 1.00)
    pkg = _add_pkg(G, "pkg:apk/alpine/busybox@1.36.1", "busybox", "1.36.1")
    G.nodes[pkg]["containers"] = ["plc-gateway"]
    G.add_edge(asset_node, pkg, edge_type="RUNS", containers={"plc-gateway"})

    vuln_path = tmp_path / "vulns.json"
    vuln_path.write_text(
        json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {
                            "id": "CVE-2026-5001",
                            "severity": "High",
                            "cvss": [{"version": "3.1", "metrics": {"baseScore": 7.8}}],
                            "fix": {"versions": []},
                        },
                        "artifact": {
                            "name": "busybox",
                            "version": "1.36.1",
                            "purl": "pkg:apk/alpine/busybox@1.36.1?distro=alpine-3.18",
                        },
                    },
                    {
                        # Duplicate (package, cve_id) from same container should not add a second edge
                        "vulnerability": {
                            "id": "CVE-2026-5001",
                            "severity": "High",
                            "cvss": [{"version": "3.1", "metrics": {"baseScore": 7.8}}],
                            "fix": {"versions": []},
                        },
                        "artifact": {
                            "name": "busybox",
                            "version": "1.36.1",
                            "purl": "pkg:apk/alpine/busybox@1.36.1?distro=alpine-3.18",
                        },
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    audit = graph_risk.attach_vulnerabilities(G, "plc-gateway", asset_node, vuln_path)
    has_vuln_edges = sum(1 for _, _, d in G.edges(data=True) if d.get("edge_type") == "HAS_VULN")

    assert audit["raw_matches"] == 2
    assert len(audit["unique_pairs"]) == 1
    assert has_vuln_edges == len(audit["unique_pairs"])
    assert audit["missing_fix_examples"][0]["fixed_version"] == "NO_FIX_AVAILABLE"


def test_cyclic_os_dependencies_and_gamma_ablation() -> None:
    """(l) Cycles (libc <-> busybox) do not loop/crash under G.reverse() BFS, and gamma ablation runs."""
    G = nx.DiGraph()
    plc = _add_asset(G, "plc-gateway", 1.00)
    libc = _add_pkg(G, "pkg:apk/alpine/libc@1.0", "libc")
    busybox = _add_pkg(G, "pkg:apk/alpine/busybox@1.0", "busybox")

    G.add_edge(plc, libc, edge_type="RUNS")
    G.add_edge(libc, busybox, edge_type="DEPENDS_ON")
    G.add_edge(busybox, libc, edge_type="DEPENDS_ON")  # Mutual cycle
    G.add_edge(busybox, _add_vuln(G, "CVE-2026-7001", 8.8), edge_type="HAS_VULN")

    ablation = graph_risk.run_gamma_ablation(G, gammas=(0.5, 0.7, 0.85), top_k=10)
    assert set(ablation["results"].keys()) == {"0.50", "0.70", "0.85"}
    assert ablation["results"]["0.85"]["top_k_packages"][0]["package"] == "busybox"
    assert ablation["results"]["0.50"]["top_k_overlap_vs_ref"] == 1


def test_exact_hand_calculated_3_node_toy_graph_and_flipped_sign() -> None:
    """(m) Verify exact hand-calculated R_prop via pytest.approx and catch a flipped hub-boost sign."""
    import math
    import pytest

    G = nx.DiGraph()
    plc = _add_asset(G, "plc-gateway", 1.00)
    pkg = _add_pkg(G, "pkg:test/toy@1.0", "toy")
    vuln = _add_vuln(G, "CVE-2026-0001", 8.0)

    # 3-node toy graph: Asset -> Package -> Vulnerability (d=1, in_deg=1)
    G.add_edge(plc, pkg, edge_type="RUNS")
    G.add_edge(pkg, vuln, edge_type="HAS_VULN")

    gamma = 0.85
    alpha = 0.15
    expected_reach = 1.00 * (gamma ** 1)  # 0.85
    expected_mult = 1.0 + alpha * math.log(1.0 + 1)  # 1.103972...
    expected_r_prop = (8.0 / 10.0) * expected_reach * expected_mult  # 0.750701...

    ranked = graph_risk.compute_risk_scores(G, gamma=gamma, alpha=alpha)
    assert len(ranked) == 1
    row = ranked[0]

    assert row["reach_impact"] == pytest.approx(expected_reach, abs=1e-4)
    assert row["centrality_multiplier"] == pytest.approx(expected_mult, abs=1e-4)
    assert row["propagated_risk_score"] == pytest.approx(expected_r_prop, abs=1e-4)

    # Flipped sign sanity check: subtracting the log hub term MUST fail equality
    flipped_mult = 1.0 - alpha * math.log(1.0 + 1)  # 0.896027...
    flipped_r_prop = (8.0 / 10.0) * expected_reach * flipped_mult  # 0.609299...
    with pytest.raises(AssertionError):
        assert row["propagated_risk_score"] == pytest.approx(flipped_r_prop, abs=1e-4)


def test_cve_summary_extraction_truncation_and_fallback(tmp_path: Path) -> None:
    """(n) Offline Grype descriptions are normalised to 1 sentence <=180 chars with '' fallback."""
    import json

    # 1. Helper checks: whitespace normalisation, first-sentence split, truncation, empty fallback
    multi_sentence = {
        "description": "Issue summary:  Buffer overflow\nin cJSON 1.7.18 via cJSON_Utils.c.\nSecond sentence ignored."
    }
    assert (
        graph_risk._extract_cve_summary(multi_sentence)
        == "Issue summary: Buffer overflow in cJSON 1.7.18 via cJSON_Utils.c."
    )

    long_desc = {"description": "A " + ("very long vulnerability explanation " * 10)}
    truncated = graph_risk._extract_cve_summary(long_desc, max_chars=180)
    assert len(truncated) <= 180
    assert truncated.endswith("...")
    assert graph_risk._extract_cve_summary({}) == ""

    # 2. End-to-end attachment and ranked output check
    G = nx.DiGraph()
    asset_node = _add_asset(G, "plc-gateway", 1.00)
    pkg_with = _add_pkg(G, "pkg:test/with-desc@1.0", "with-desc", "1.0")
    pkg_none = _add_pkg(G, "pkg:test/no-desc@1.0", "no-desc", "1.0")
    G.nodes[pkg_with]["containers"] = ["plc-gateway"]
    G.nodes[pkg_none]["containers"] = ["plc-gateway"]
    G.add_edge(asset_node, pkg_with, edge_type="RUNS", containers={"plc-gateway"})
    G.add_edge(asset_node, pkg_none, edge_type="RUNS", containers={"plc-gateway"})

    vuln_path = tmp_path / "vulns_desc.json"
    vuln_path.write_text(
        json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {
                            "id": "CVE-2026-8001",
                            "severity": "High",
                            "cvss": [{"version": "3.1", "metrics": {"baseScore": 8.0}}],
                            "fix": {"versions": ["1.0.1"]},
                            "description": "First sentence\twith  extra spaces. Second sentence skipped.",
                        },
                        "artifact": {
                            "name": "with-desc",
                            "version": "1.0",
                            "purl": "pkg:test/with-desc@1.0",
                        },
                    },
                    {
                        "vulnerability": {
                            "id": "CVE-2026-8002",
                            "severity": "High",
                            "cvss": [{"version": "3.1", "metrics": {"baseScore": 7.5}}],
                            "fix": {"versions": []},
                        },
                        "artifact": {
                            "name": "no-desc",
                            "version": "1.0",
                            "purl": "pkg:test/no-desc@1.0",
                        },
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    graph_risk.attach_vulnerabilities(G, "plc-gateway", asset_node, vuln_path)
    ranked = graph_risk.compute_risk_scores(G, gamma=0.85, alpha=0.15)
    by_pkg = {r["package"]: r for r in ranked}
    assert by_pkg["with-desc"]["cve_summary"] == "First sentence with extra spaces."
    assert by_pkg["no-desc"]["cve_summary"] == ""


def test_inferred_npm_path_edges_connect_nested_packages(tmp_path: Path) -> None:
    """(o) Nested npm `node_modules/` paths infer parent -> child edges without lockfile parsing."""
    import json

    sbom_dir = tmp_path / "sboms"
    vuln_dir = tmp_path / "vulns"
    sbom_dir.mkdir()
    vuln_dir.mkdir()

    assets_path = tmp_path / "asset_profiles.json"
    assets_path.write_text(
        json.dumps(
            {
                "assets": [
                    {
                        "asset_id": "plc-gateway",
                        "role": "PLC Gateway",
                        "image": "example/plc:1.0",
                        "c_phys": 1.0,
                        "criticality_tier": "L1-L2",
                        "sbom_filename": "plc.json",
                        "vuln_filename": "plc_vulns.json",
                    }
                ],
                "scoring_hyperparameters": {
                    "hop_decay_gamma": 0.85,
                    "centrality_alpha": 0.15,
                    "vcs_lambda": 0.70,
                },
            }
        ),
        encoding="utf-8",
    )

    (sbom_dir / "plc.json").write_text(
        json.dumps(
            {
                "components": [
                    {
                        "bom-ref": "c1",
                        "name": "node-red-docker",
                        "version": "3.1.9",
                        "purl": "pkg:npm/node-red-docker@3.1.9",
                        "properties": [
                            {"name": "syft:location:0:path", "value": "/usr/src/node-red/package.json"}
                        ],
                    },
                    {
                        "bom-ref": "c2",
                        "name": "body-parser",
                        "version": "1.20.2",
                        "purl": "pkg:npm/body-parser@1.20.2",
                        "properties": [
                            {
                                "name": "syft:location:0:path",
                                "value": "/usr/src/node-red/node_modules/body-parser/package.json",
                            }
                        ],
                    },
                    {
                        "bom-ref": "c3",
                        "name": "iconv-lite",
                        "version": "0.4.24",
                        "purl": "pkg:npm/iconv-lite@0.4.24",
                        "properties": [
                            {
                                "name": "syft:location:0:path",
                                "value": "/usr/src/node-red/node_modules/body-parser/node_modules/iconv-lite/package.json",
                            }
                        ],
                    },
                ],
                "dependencies": [],
            }
        ),
        encoding="utf-8",
    )
    (vuln_dir / "plc_vulns.json").write_text(
        json.dumps(
            {
                "matches": [
                    {
                        "vulnerability": {
                            "id": "CVE-2026-8100",
                            "severity": "High",
                            "cvss": [{"version": "3.1", "metrics": {"baseScore": 8.0}}],
                            "fix": {"versions": ["0.4.25"]},
                        },
                        "artifact": {
                            "name": "iconv-lite",
                            "version": "0.4.24",
                            "purl": "pkg:npm/iconv-lite@0.4.24",
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    G, _, orphan_report = graph_risk.build_cyber_physical_graph(assets_path, sbom_dir, vuln_dir)
    assert orphan_report["plc-gateway"]["orphan_nodes"] == 0
    assert G["pkg:npm/node-red-docker@3.1.9"]["pkg:npm/body-parser@1.20.2"]["edge_source"] == "inferred_npm_path"
    assert G["pkg:npm/body-parser@1.20.2"]["pkg:npm/iconv-lite@0.4.24"]["edge_source"] == "inferred_npm_path"

    ranked = graph_risk.compute_risk_scores(G, gamma=0.85, alpha=0.15)
    assert len(ranked) == 1
    assert ranked[0]["package"] == "iconv-lite"
    assert ranked[0]["min_hop_distance"] == 3


def test_fix_uses_scanner_suggestion_and_stays_with_its_package(tmp_path: Path) -> None:
    """Real case: `node` must get 22.23.4 (not 11.0.0), and `brotli-libs` must stay unfixed."""
    import json

    def match(name: str, version: str, fixes: list[str], suggested: str | None) -> dict:
        return {
            "vulnerability": {
                "id": "CVE-2026-111497",
                "severity": "Critical",
                "cvss": [{"version": "3.1", "metrics": {"baseScore": 9.8}}],
                "fix": {"versions": fixes},
            },
            "matchDetails": [{"fix": {"suggestedVersion": suggested}} if suggested else {}],
            "artifact": {"name": name, "version": version, "purl": f"pkg:generic/{name}@{version}"},
        }

    node = match("node", "16.20.2", ["11.0.0", "22.23.4", "24.22.1", "26.12.1"], "22.23.4")
    brotli = match("brotli-libs", "1.0.9-r14", [], None)

    for order, matches in enumerate(([node, brotli], [brotli, node])):
        G = nx.DiGraph()
        asset = _add_asset(G, "plc-gateway", 1.00)
        path = tmp_path / f"vulns{order}.json"
        path.write_text(json.dumps({"matches": matches}), encoding="utf-8")
        graph_risk.attach_vulnerabilities(G, "plc-gateway", asset, path)
        fixes = {r["package"]: r["fixed_version"] for r in graph_risk.compute_risk_scores(G)}
        assert fixes == {"node": "22.23.4", "brotli-libs": "NO_FIX_AVAILABLE"}
