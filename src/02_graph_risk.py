"""Step 2 (Air-Gapped): Deterministic NetworkX Cyber-Physical Risk Propagation.

Why I built this:
  A normal Grype report looks at each bug by itself. It can treat a "Critical"
  bug in a read-only dashboard chart the same way it treats a "High" bug sitting
  right next to a factory Programmable Logic Controller (PLC). In this script,
  I link every software package upward to the real factory machines that use
  it. I then pass risk up those links using simple, repeatable maths so the
  bugs that could actually stop the shop floor rise to the top of the list.

Builds a directed heterogeneous graph G = (V, E) from the 5 CycloneDX 1.5
Software Bills of Materials (SBOMs), 5 offline Grype reports, and shop-floor
criticality profiles (`data/asset_profiles.json`). Zero internet or Large
Language Model (LLM) calls.

Nodes:
  - Asset (`asset:<id>`)            with physical criticality C_phys
  - Package (`<canonical_purl>`)    deduplicated across containers (query stripped)
  - Vulnerability (`vuln:<cve_id>`) with Common Vulnerability Scoring System (CVSS)
                                    score and Grype fix version

Edges:
  - Asset -> Package         (`RUNS`)
  - Package -> Package       (`DEPENDS_ON`)
  - Package -> Vulnerability (`HAS_VULN`)

Risk metrics computed side-by-side (zero machine learning training required):
  1. Cyber-Physical Propagated Risk Score (R_prop):
       R_prop(p) = (CVSS_max(p) / 10)
                   * sum_{a in Reach(p)} [C_phys(a) * gamma^d(a, p)]
                   * (1 + alpha * ln(1 + deg_in(p)))
  2. Vulnerability Cascade Score (VCS, DG-VCP, Dec 2026 — deterministic seed):
       VCS_i = lambda * R_i(T) + (1 - lambda) * b_i   (lambda = 0.7)
     where R_i(T) is T-step damped neighbour diffusion seeded deterministically
     with CVSS_max/10 (and Asset C_phys) instead of a trained Graph Attention
     Network (GAT), and b_i is normalised betweenness centrality on the dependency
     graph.
  3. Open-World Orphan Ratio (arXiv:2607.22140, July 2026):
       rho(S) = |{v in V : deg_G(v) = 0}| / |V|
     Measured per container SBOM (raw package DEPENDS_ON graph before attaching
     Asset root edges). Flags rho(S) > 0.5 as "sparse / unknown" (not safe).
  4. CISA/SEI Stakeholder-Specific Vulnerability Categorisation (SSVC)-inspired
     decision buckets: Act / Attend / Track.

Authorship note: All architectural decisions are mine; I used AI to polish
comments and look up less common syntax.
"""

from __future__ import annotations

import json
import math
import re
from collections import Counter, deque
from pathlib import Path
from typing import Any

import networkx as nx

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_ASSETS_PATH = REPO_ROOT / "data" / "asset_profiles.json"
DEFAULT_SBOM_DIR = REPO_ROOT / "data" / "sboms"
DEFAULT_VULN_DIR = REPO_ROOT / "data" / "vulns"
DEFAULT_OUTPUT_PATH = REPO_ROOT / "outputs" / "prioritized_risks.json"
DEFAULT_GRAPH_PATH = REPO_ROOT / "outputs" / "cyber_physical_graph.json"

SEVERITY_CVSS_FALLBACK = {
    "Critical": 9.5,
    "High": 7.5,
    "Medium": 5.5,
    "Low": 3.0,
    "Negligible": 1.0,
    "Unknown": 1.0,
}


def canonical_purl(purl: str | None, name: str = "", version: str = "") -> str:
    """Normalise a Package URL by stripping distro/arch query suffixes.

    Keeping `pkg:<type>/<namespace>/<name>@<version>` merges identical shared
    libraries across containers (for example, Alpine `openssl` or Go `x/net`)
    into one Package node so cross-machine blast radius is captured accurately.
    """
    if purl and purl.strip():
        return purl.strip().split("?", 1)[0]
    clean_name = (name or "unknown").strip()
    clean_ver = (version or "unknown").strip()
    return f"pkg:unknown/{clean_name}@{clean_ver}"


def _extract_ecosystem(purl: str) -> str:
    if purl.startswith("pkg:"):
        return purl.split(":", 1)[1].split("/", 1)[0]
    return "unknown"


def _extract_cvss_score(vuln: dict[str, Any]) -> float:
    """Return the highest CVSS v3.x baseScore (falling back to v2 only if absent)."""
    best_v3 = 0.0
    best_v2 = 0.0
    best_other = 0.0
    for entry in vuln.get("cvss") or []:
        metrics = entry.get("metrics") or {}
        score = metrics.get("baseScore")
        if not isinstance(score, (int, float)) or isinstance(score, bool):
            continue
        val = float(score)
        version = str(entry.get("version") or "").strip()
        if version.startswith("3."):
            if val > best_v3:
                best_v3 = val
        elif version.startswith("2."):
            if val > best_v2:
                best_v2 = val
        elif val > best_other:
            best_other = val
    for candidate in (best_v3, best_v2, best_other):
        if candidate > 0.0:
            return round(min(candidate, 10.0), 2)
    return SEVERITY_CVSS_FALLBACK.get(vuln.get("severity", "Unknown"), 1.0)


def _extract_fixed_version(vuln: dict[str, Any], match_details: list[dict[str, Any]] | None = None) -> str:
    # Grype lists one fix per release branch; its suggested version suits the installed one.
    for detail in match_details or []:
        suggested = (detail.get("fix") or {}).get("suggestedVersion")
        if suggested:
            return str(suggested)
    versions = (vuln.get("fix") or {}).get("versions") or []
    return str(versions[0]) if versions else "NO_FIX_AVAILABLE"


def _extract_cve_summary(vuln: dict[str, Any], max_chars: int = 180) -> str:
    """Return a clean one-sentence vulnerability summary capped at `max_chars`."""
    raw = str(vuln.get("description") or "")
    clean = " ".join(raw.split())
    if not clean:
        return ""
    first_sentence = re.split(r"(?<=[.!?])\s+", clean, maxsplit=1)[0]
    if len(first_sentence) <= max_chars:
        return first_sentence
    clipped = first_sentence[: max_chars - 3].rsplit(" ", 1)[0].rstrip(" ,;:")
    if not clipped:
        clipped = first_sentence[: max_chars - 3]
    return f"{clipped}..."


def _infer_npm_path_edges(components: list[dict[str, Any]]) -> list[tuple[str, str]]:
    """Infer npm parent -> child links from nested `node_modules/` paths in Syft SBOMs."""
    dir_to_pkg: dict[str, str] = {}
    pkg_paths: list[tuple[str, str]] = []
    for comp in components:
        raw_purl = comp.get("purl")
        if not raw_purl:
            continue
        pkg_key = canonical_purl(raw_purl, comp.get("name", ""), comp.get("version", ""))
        if not pkg_key.startswith("pkg:npm/"):
            continue
        for prop in comp.get("properties") or []:
            prop_name = str(prop.get("name") or "")
            if prop_name.startswith("syft:location:") and prop_name.endswith(":path"):
                path = str(prop.get("value") or "")
                if path.endswith("/package.json"):
                    pkg_dir = path[: -len("/package.json")]
                    dir_to_pkg[pkg_dir] = pkg_key
                    pkg_paths.append((pkg_dir, pkg_key))

    edges: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for pkg_dir, child_pkg in pkg_paths:
        if "/node_modules/" not in pkg_dir:
            continue
        parent_dir = pkg_dir.rsplit("/node_modules/", 1)[0]
        parent_pkg = dir_to_pkg.get(parent_dir)
        if parent_pkg and parent_pkg != child_pkg and (parent_pkg, child_pkg) not in seen:
            seen.add((parent_pkg, child_pkg))
            edges.append((parent_pkg, child_pkg))
    return edges


def _add_asset_edge(
    G: nx.DiGraph,
    u: str,
    v: str,
    edge_type: str,
    asset_id: str,
    edge_source: str = "sbom_dependency",
) -> None:
    """Add a directed edge tagged with the container `asset_id` and its `edge_source`."""
    if G.has_edge(u, v):
        G[u][v].setdefault("containers", set()).add(asset_id)
        if (
            G[u][v].get("edge_source") == "fallback_container_membership"
            and edge_source != "fallback_container_membership"
        ):
            G[u][v]["edge_source"] = edge_source
    else:
        G.add_edge(
            u,
            v,
            edge_type=edge_type,
            containers={asset_id},
            edge_source=edge_source,
        )


def attach_vulnerabilities(
    G: nx.DiGraph,
    asset_id: str,
    asset_node: str,
    vuln_path: Path,
    namever_to_pkg: dict[tuple[str, str], str] | None = None,
) -> dict[str, Any]:
    """Attach Vulnerability nodes and HAS_VULN edges from a Grype JSON report.

    Returns audit stats including raw match count, unique (package, cve_id)
    pairs, and sample missing-fix records for verification.
    """
    lookup = namever_to_pkg or {}
    raw_matches = 0
    unique_pairs: set[tuple[str, str]] = set()
    missing_fix_examples: list[dict[str, Any]] = []

    if not vuln_path.is_file():
        return {
            "raw_matches": 0,
            "unique_pairs": unique_pairs,
            "missing_fix_examples": missing_fix_examples,
        }

    grype = json.loads(vuln_path.read_text(encoding="utf-8"))
    for match in grype.get("matches", []):
        vuln = match.get("vulnerability") or {}
        artifact = match.get("artifact") or {}

        cve_id = str(vuln.get("id") or "").strip()
        if not cve_id:
            continue
        raw_matches += 1

        art_name = str(artifact.get("name") or "")
        art_ver = str(artifact.get("version") or "")
        pkg_key = canonical_purl(artifact.get("purl"), art_name, art_ver)

        if pkg_key not in G and (art_name, art_ver) in lookup:
            pkg_key = lookup[(art_name, art_ver)]

        if pkg_key not in G:
            G.add_node(
                pkg_key,
                node_type="Package",
                purl=pkg_key,
                name=art_name,
                version=art_ver,
                ecosystem=_extract_ecosystem(pkg_key),
                containers=[asset_id],
            )
            _add_asset_edge(
                G,
                asset_node,
                pkg_key,
                "RUNS",
                asset_id,
                edge_source="fallback_container_membership",
            )
        elif asset_id not in G.nodes[pkg_key]["containers"]:
            G.nodes[pkg_key]["containers"].append(asset_id)
            _add_asset_edge(
                G,
                asset_node,
                pkg_key,
                "RUNS",
                asset_id,
                edge_source="fallback_container_membership",
            )

        vuln_node = f"vuln:{cve_id}"
        cvss_score = _extract_cvss_score(vuln)
        fixed_ver = _extract_fixed_version(vuln, match.get("matchDetails"))
        severity = str(vuln.get("severity") or "Unknown")
        cve_summary = _extract_cve_summary(vuln)

        if vuln_node not in G:
            G.add_node(
                vuln_node,
                node_type="Vulnerability",
                cve_id=cve_id,
                severity=severity,
                cvss=cvss_score,
                cve_summary=cve_summary,
            )
        else:
            # Keep highest CVSS
            if cvss_score > G.nodes[vuln_node]["cvss"]:
                G.nodes[vuln_node]["cvss"] = cvss_score
            if not G.nodes[vuln_node].get("cve_summary") and cve_summary:
                G.nodes[vuln_node]["cve_summary"] = cve_summary

        # The fix belongs to this package, not the CVE: two packages can share a CVE but not a fix.
        if (
            not G.has_edge(pkg_key, vuln_node)
            or G.edges[pkg_key, vuln_node]["fixed_version"] == "NO_FIX_AVAILABLE"
        ):
            G.add_edge(pkg_key, vuln_node, edge_type="HAS_VULN", fixed_version=fixed_ver)
        unique_pairs.add((pkg_key, cve_id))
        if fixed_ver == "NO_FIX_AVAILABLE" and len(missing_fix_examples) < 5:
            missing_fix_examples.append(
                {
                    "asset_id": asset_id,
                    "package": art_name or pkg_key,
                    "version": art_ver or "unknown",
                    "cve_id": cve_id,
                    "severity": severity,
                    "cvss": cvss_score,
                    "fixed_version": fixed_ver,
                }
            )

    return {
        "raw_matches": raw_matches,
        "unique_pairs": unique_pairs,
        "missing_fix_examples": missing_fix_examples,
    }


# I build one directed NetworkX graph with three kinds of nodes (factory Assets,
# software Packages, and Vulnerabilities) and three kinds of links (Asset -> Package,
# Package -> Package, and Package -> Vulnerability). Using simple, repeatable maths
# gives every risky package a score without needing scarce past-breach training data.
def build_cyber_physical_graph(
    assets_path: Path = DEFAULT_ASSETS_PATH,
    sbom_dir: Path = DEFAULT_SBOM_DIR,
    vuln_dir: Path = DEFAULT_VULN_DIR,
) -> tuple[nx.DiGraph, dict[str, Any], dict[str, dict[str, Any]]]:
    """Parse all SBOMs, Grype reports, and asset profiles into one nx.DiGraph.

    Also computes the Open-World Orphan Ratio rho(S) on each container's raw
    package-level DEPENDS_ON graph *before* attaching synthetic Asset -> root edges.
    """
    profile_data = json.loads(assets_path.read_text(encoding="utf-8"))
    assets = profile_data["assets"]
    hyperparams = profile_data.get("scoring_hyperparameters", {})

    G = nx.DiGraph()
    orphan_report: dict[str, dict[str, Any]] = {}
    all_unique_vuln_pairs: set[tuple[str, str]] = set()
    total_raw_matches = 0
    missing_fix_samples: list[dict[str, Any]] = []

    for asset in assets:
        asset_id = asset["asset_id"]
        asset_node = f"asset:{asset_id}"
        G.add_node(
            asset_node,
            node_type="Asset",
            asset_id=asset_id,
            role=asset["role"],
            image=asset["image"],
            c_phys=float(asset["c_phys"]),
            criticality_tier=asset["criticality_tier"],
        )

        sbom_path = sbom_dir / asset["sbom_filename"]
        vuln_path = vuln_dir / asset["vuln_filename"]

        bomref_to_pkg: dict[str, str] = {}
        namever_to_pkg: dict[tuple[str, str], str] = {}
        local_pkg_nodes: set[str] = set()
        local_dep_targets: set[str] = set()
        raw_dep_graph = nx.DiGraph()

        # 1. Load CycloneDX 1.5 components (packages with purl) and dependency edges
        if sbom_path.is_file():
            sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
            for comp in sbom.get("components", []):
                raw_purl = comp.get("purl")
                if not raw_purl:
                    continue  # Skip file-level entries without a Package URL
                pkg_key = canonical_purl(raw_purl, comp.get("name", ""), comp.get("version", ""))
                name = str(comp.get("name", ""))
                version = str(comp.get("version", ""))
                bom_ref = comp.get("bom-ref")

                if pkg_key not in G:
                    G.add_node(
                        pkg_key,
                        node_type="Package",
                        purl=pkg_key,
                        name=name,
                        version=version,
                        ecosystem=_extract_ecosystem(pkg_key),
                        containers=[asset_id],
                    )
                else:
                    if asset_id not in G.nodes[pkg_key]["containers"]:
                        G.nodes[pkg_key]["containers"].append(asset_id)

                local_pkg_nodes.add(pkg_key)
                raw_dep_graph.add_node(pkg_key)
                if bom_ref:
                    bomref_to_pkg[bom_ref] = pkg_key
                namever_to_pkg[(name, version)] = pkg_key

            # Add directed Package -> Package (`DEPENDS_ON`) edges
            for dep in sbom.get("dependencies", []):
                src_pkg = bomref_to_pkg.get(dep.get("ref", ""))
                if not src_pkg:
                    continue
                for tgt_ref in dep.get("dependsOn") or []:
                    tgt_pkg = bomref_to_pkg.get(tgt_ref)
                    if tgt_pkg and tgt_pkg != src_pkg:
                        _add_asset_edge(
                            G,
                            src_pkg,
                            tgt_pkg,
                            "DEPENDS_ON",
                            asset_id,
                            edge_source="sbom_dependency",
                        )
                        raw_dep_graph.add_edge(src_pkg, tgt_pkg)
                        local_dep_targets.add(tgt_pkg)

            # Infer npm parent -> child edges from nested `node_modules/` paths
            for parent_pkg, child_pkg in _infer_npm_path_edges(sbom.get("components", [])):
                if parent_pkg in local_pkg_nodes and child_pkg in local_pkg_nodes:
                    _add_asset_edge(
                        G,
                        parent_pkg,
                        child_pkg,
                        "DEPENDS_ON",
                        asset_id,
                        edge_source="inferred_npm_path",
                    )
                    raw_dep_graph.add_edge(parent_pkg, child_pkg)
                    local_dep_targets.add(child_pkg)

            # Open-World Orphan Ratio check (arXiv:2607.22140) on raw SBOM dependency graph
            orphan_info = compute_orphan_ratio(raw_dep_graph)
            orphan_pkgs = {n for n, deg in raw_dep_graph.degree() if deg == 0}
            fallback_edges_added = 0

            # Connect Asset -> top-level packages (`RUNS`) so hop distance reflects real depth.
            # Orphan packages (no DEPENDS_ON edges) are attached via fallback container membership
            # so Reverse BFS still reaches the parent Asset instead of scoring critical bugs as 0.0.
            root_pkgs = local_pkg_nodes - local_dep_targets
            for pkg_key in root_pkgs:
                if pkg_key in orphan_pkgs:
                    _add_asset_edge(
                        G,
                        asset_node,
                        pkg_key,
                        "RUNS",
                        asset_id,
                        edge_source="fallback_container_membership",
                    )
                    fallback_edges_added += 1
                else:
                    _add_asset_edge(
                        G,
                        asset_node,
                        pkg_key,
                        "RUNS",
                        asset_id,
                        edge_source="declared_root",
                    )

            # Safeguard: if cyclic dependencies left any local package unreachable, attach directly
            # within this asset's own subgraph
            def _asset_reachable() -> set[str]:
                seen: set[str] = set()
                q: deque[str] = deque([asset_node])
                while q:
                    cur = q.popleft()
                    for nbr in G.successors(cur):
                        if nbr in seen or G.nodes[nbr].get("node_type") != "Package":
                            continue
                        if asset_id in G[cur][nbr].get("containers", ()):
                            seen.add(nbr)
                            q.append(nbr)
                return seen

            reachable_from_asset = _asset_reachable()
            for pkg_key in local_pkg_nodes - reachable_from_asset:
                _add_asset_edge(
                    G,
                    asset_node,
                    pkg_key,
                    "RUNS",
                    asset_id,
                    edge_source="fallback_container_membership",
                )
                fallback_edges_added += 1

            orphan_info["fallback_edges_added"] = fallback_edges_added
            orphan_report[asset_id] = orphan_info

        # 2. Load offline Grype vulnerability matches
        vuln_audit = attach_vulnerabilities(
            G=G,
            asset_id=asset_id,
            asset_node=asset_node,
            vuln_path=vuln_path,
            namever_to_pkg=namever_to_pkg,
        )
        total_raw_matches += vuln_audit["raw_matches"]
        all_unique_vuln_pairs.update(vuln_audit["unique_pairs"])
        for example in vuln_audit["missing_fix_examples"]:
            if len(missing_fix_samples) < 5:
                missing_fix_samples.append(example)

    has_vuln_edges = sum(
        1 for _, _, d in G.edges(data=True) if d.get("edge_type") == "HAS_VULN"
    )
    G.graph["vuln_attachment_audit"] = {
        "raw_grype_matches": total_raw_matches,
        "unique_pkg_cve_pairs": len(all_unique_vuln_pairs),
        "attached_has_vuln_edges": has_vuln_edges,
        "counts_match": has_vuln_edges == len(all_unique_vuln_pairs),
        "missing_fix_examples": missing_fix_samples,
    }

    return G, hyperparams, orphan_report


def compute_orphan_ratio(raw_graph: nx.Graph | nx.DiGraph, threshold: float = 0.5) -> dict[str, Any]:
    """Open-World Orphan Ratio rho(S) check (arXiv:2607.22140, July 2026).

    rho(S) = |{v in V : deg(v) = 0}| / |V|
    If rho(S) > 0.5, the SBOM dependency graph is too sparse to trust reachability
    filtering — silence must be treated as "unknown", not "safe".
    """
    n_nodes = raw_graph.number_of_nodes()
    if n_nodes == 0:
        return {
            "num_nodes": 0,
            "num_edges": 0,
            "orphan_nodes": 0,
            "orphan_ratio": 0.0,
            "sparse_warning": False,
            "trust_status": "empty",
        }
    orphans = sum(1 for _, deg in raw_graph.degree() if deg == 0)
    ratio = orphans / n_nodes
    is_sparse = ratio > threshold
    return {
        "num_nodes": n_nodes,
        "num_edges": raw_graph.number_of_edges(),
        "orphan_nodes": orphans,
        "orphan_ratio": round(ratio, 4),
        "sparse_warning": is_sparse,
        "trust_status": "sparse_unknown" if is_sparse else "ok_for_reachability",
    }


def compute_vcs_scores(
    G: nx.DiGraph,
    vcs_lambda: float = 0.7,
    diffusion_steps: int = 3,
    decay: float = 0.85,
) -> dict[str, dict[str, float]]:
    """Vulnerability Cascade Score (VCS, DG-VCP, Dec 2026) with deterministic seeding.

    Instead of a trained Graph Attention Network (GAT), I seed each node
    deterministically:
      - Package node p: R^(0)_p = CVSS_max(p) / 10  (0.0 if no direct CVE)
      - Asset node a:   R^(0)_a = C_phys(a)

    I run T-step damped neighbour diffusion over the directed Asset+Package
    subgraph (incoming edges carry upstream criticality; outgoing edges carry
    downstream vulnerability risk), normalise R(T) and betweenness centrality
    b_i to [0, 1], and blend:
      VCS_i = lambda * R_norm_i(T) + (1 - lambda) * b_norm_i
    """
    ap_nodes = [
        n for n, d in G.nodes(data=True)
        if d.get("node_type") in ("Asset", "Package")
    ]
    sub = G.subgraph(ap_nodes)
    if sub.number_of_nodes() == 0:
        return {}

    # 1. Deterministic initial seed R^(0)
    r_init: dict[str, float] = {}
    for n in sub.nodes():
        nd = G.nodes[n]
        if nd.get("node_type") == "Asset":
            r_init[n] = float(nd.get("c_phys", 0.0))
        else:
            vulns = [
                float(G.nodes[v].get("cvss", 0.0))
                for v in G.successors(n)
                if G.nodes[v].get("node_type") == "Vulnerability"
            ]
            r_init[n] = (max(vulns) / 10.0) if vulns else 0.0

    # 2. Iterative damped neighbour diffusion over undirected projection (cascade exposure)
    undir = sub.to_undirected()
    r_curr = dict(r_init)
    for _ in range(max(1, diffusion_steps)):
        r_next: dict[str, float] = {}
        for n in sub.nodes():
            nbrs = list(undir.neighbors(n))
            if nbrs:
                nbr_avg = sum(r_curr[nb] for nb in nbrs) / len(nbrs)
                r_next[n] = (1.0 - decay) * r_init[n] + decay * (0.5 * r_init[n] + 0.5 * nbr_avg)
            else:
                r_next[n] = r_init[n]
        r_curr = r_next

    max_r = max(r_curr.values()) if r_curr else 1.0
    if max_r <= 0.0:
        max_r = 1.0

    # 3. Normalised betweenness centrality b_i on the Asset+Package graph
    betw = nx.betweenness_centrality(sub, normalized=True)
    max_b = max(betw.values()) if betw else 1.0
    if max_b <= 0.0:
        max_b = 1.0

    out: dict[str, dict[str, float]] = {}
    for n in sub.nodes():
        r_norm = r_curr[n] / max_r
        b_norm = betw[n] / max_b
        vcs_val = vcs_lambda * r_norm + (1.0 - vcs_lambda) * b_norm
        out[n] = {
            "r_diffused": round(r_curr[n], 4),
            "r_diffused_norm": round(r_norm, 4),
            "betweenness": round(betw[n], 6),
            "betweenness_norm": round(b_norm, 4),
            "vcs_score": round(vcs_val, 4),
        }
    return out


def assign_ssvc_bucket(
    cvss_max: float,
    max_c_phys: float,
    fixed_version: str,
    in_sparse_asset: bool = False,
) -> str:
    """Map deterministic risk signals onto CISA/SEI SSVC decision buckets.

    - Act:    Critical/High (CVSS >= 7.5) touching Control/Conduit (C_phys >= 0.75)
              with an immediate patch or very high severity (CVSS >= 9.0).
    - Attend: High/Medium risk on important assets, unpatched High risk, OR any
              CVSS >= 7.0 bug touching a `sparse_unknown` SBOM (open-world safety floor).
    - Track:  Lower severity or read-only/operations assets (C_phys <= 0.50 & CVSS < 7.0).
    """
    has_fix = fixed_version != "NO_FIX_AVAILABLE"
    if max_c_phys >= 1.00 and (cvss_max >= 9.0 or (cvss_max >= 7.5 and has_fix)):
        return "Act"
    if max_c_phys >= 0.75 and cvss_max >= 7.5:
        return "Act" if has_fix else "Attend"
    if cvss_max >= 7.0 or (max_c_phys >= 0.75 and cvss_max >= 5.0):
        return "Attend"
    if in_sparse_asset and cvss_max >= 7.0:
        return "Attend"
    return "Track"


def reverse_bfs_to_assets(
    G: nx.DiGraph,
    pkg_node: str,
    G_rev: nx.DiGraph | None = None,
    asset_rev_views: dict[str, nx.DiGraph] | None = None,
) -> tuple[dict[str, int], dict[str, list[str]]]:
    """Compute shortest reverse paths to Assets using `G.reverse()` and NetworkX BFS.

    Uses `nx.single_source_shortest_path_length()` (iterative BFS, cycle-safe for
    OS packages such as `libc` and `busybox`) instead of recursive DFS. When
    edge-level `containers` provenance is present, each container is traced in its
    own edge-filtered reversed view so versions never bleed across containers.
    """
    if pkg_node not in G:
        return {}, {}

    rev_graph = G_rev if G_rev is not None else G.reverse(copy=False)
    distances: dict[str, int] = {}
    paths: dict[str, list[str]] = {}
    declared_containers = G.nodes[pkg_node].get("containers")

    if not declared_containers:
        lengths = nx.single_source_shortest_path_length(rev_graph, pkg_node)
        for target, dist in lengths.items():
            if G.nodes[target].get("node_type") == "Asset":
                distances[target] = int(dist)
                rev_path = nx.shortest_path(rev_graph, source=pkg_node, target=target)
                paths[target] = list(reversed(rev_path))
        return distances, paths

    # Provenance-aware reverse BFS via per-container filtered reversed views
    for asset_id in declared_containers:
        target_asset = f"asset:{asset_id}"
        if asset_rev_views is not None and asset_id in asset_rev_views:
            sub_rev = asset_rev_views[asset_id]
        else:
            def _edge_ok(u: str, v: str, _aid: str = asset_id) -> bool:
                edge_containers = rev_graph[u][v].get("containers")
                return edge_containers is None or _aid in edge_containers

            sub_rev = nx.subgraph_view(rev_graph, filter_edge=_edge_ok)

        if pkg_node not in sub_rev:
            continue
        lengths = nx.single_source_shortest_path_length(sub_rev, pkg_node)
        if target_asset in lengths:
            distances[target_asset] = int(lengths[target_asset])
            rev_path = nx.shortest_path(sub_rev, source=pkg_node, target=target_asset)
            paths[target_asset] = list(reversed(rev_path))

    return distances, paths


def extract_two_hop_paths(
    G: nx.DiGraph,
    asset_paths: dict[str, list[str]],
    max_paths: int = 4,
) -> list[str]:
    """Format concise human-readable dependency chains for Step 3 GraphRAG (<500 tokens)."""
    formatted: list[str] = []
    # Sort by highest C_phys first, then shortest hop count
    ordered = sorted(
        asset_paths.items(),
        key=lambda kv: (-float(G.nodes[kv[0]].get("c_phys", 0.0)), len(kv[1]), kv[0]),
    )
    for _, chain in ordered[:max_paths]:
        labels: list[str] = []
        for n in chain:
            nd = G.nodes[n]
            if nd.get("node_type") == "Asset":
                labels.append(f"{nd['asset_id']} (C_phys={nd['c_phys']:.2f})")
            else:
                ver = f"@{nd['version']}" if nd.get("version") else ""
                labels.append(f"{nd.get('name', n)}{ver}")
        # Keep chains compact if very deep: Asset -> ... -> parent -> pkg
        if len(labels) > 4:
            labels = [labels[0], "...", labels[-2], labels[-1]]
        formatted.append(" -> ".join(labels))
    return formatted


def compute_risk_scores(
    G: nx.DiGraph,
    gamma: float = 0.85,
    alpha: float = 0.15,
    vcs_lambda: float = 0.7,
    sparse_assets: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Compute both R_prop(p) and cited DG-VCP VCS scores for every vulnerable package.

    Open-world sparse-SBOM handling (Zieba-Kozarzewski, arXiv:2607.22140v4, 2026):
      - Option A: For any asset in `sparse_assets` (orphan ratio rho > 0.50), treat
        effective hop distance conservatively as d_eff = 1 (no gamma^d decay discount)
        and attach `reachability_confidence = "LOW_SPARSE_SBOM"` for operator alerts.
      - Option B: Enforce an SSVC escalation floor so CVSS >= 7.0 alerts touching a
        sparse asset can never fall to `Track` (minimum `Attend`).
    """
    sparse_set = sparse_assets or set()
    ap_nodes = [
        n for n, d in G.nodes(data=True)
        if d.get("node_type") in ("Asset", "Package")
    ]
    G_rev = G.subgraph(ap_nodes).reverse(copy=False)
    asset_ids = sorted(
        str(d.get("asset_id"))
        for _, d in G.nodes(data=True)
        if d.get("node_type") == "Asset" and d.get("asset_id")
    )
    asset_rev_views: dict[str, nx.DiGraph] = {
        aid: nx.subgraph_view(
            G_rev,
            filter_edge=lambda u, v, _aid=aid: (
                G_rev[u][v].get("containers") is None
                or _aid in G_rev[u][v].get("containers")
            ),
        )
        for aid in asset_ids
    }
    vcs_map = compute_vcs_scores(G, vcs_lambda=vcs_lambda, decay=gamma)
    results: list[dict[str, Any]] = []

    for node, data in G.nodes(data=True):
        if data.get("node_type") != "Package":
            continue

        vuln_nodes = [
            nbr for nbr in G.successors(node)
            if G.nodes[nbr].get("node_type") == "Vulnerability"
        ]
        if not vuln_nodes:
            continue

        # Select the highest-CVSS vulnerability on this package (tie-break deterministically by CVE ID)
        vuln_nodes.sort(
            key=lambda vn: (
                -float(G.nodes[vn].get("cvss", 0.0)),
                G.edges[node, vn].get("fixed_version", "NO_FIX_AVAILABLE") == "NO_FIX_AVAILABLE",
                G.nodes[vn].get("cve_id", vn),
            )
        )
        top_vuln = G.nodes[vuln_nodes[0]]
        cvss_max = float(top_vuln.get("cvss", 0.0))

        asset_distances, asset_paths = reverse_bfs_to_assets(
            G,
            node,
            G_rev=G_rev,
            asset_rev_views=asset_rev_views,
        )
        if not asset_distances:
            continue

        # Sum C_phys(a) * gamma^d_eff(a, p) over all reachable physical assets.
        # Sparse SBOMs (rho > 0.5) use conservative d_eff = 1 (no decay discount).
        reach_impact = 0.0
        affected_assets: list[str] = []
        hit_sparse_assets: list[str] = []
        max_c_phys = 0.0
        min_hops = min(asset_distances.values())
        eff_distances: list[int] = []

        for asset_node, dist in sorted(asset_distances.items()):
            aid = str(G.nodes[asset_node].get("asset_id", asset_node))
            c_phys = float(G.nodes[asset_node].get("c_phys", 0.0))
            if aid in sparse_set:
                eff_dist = 1
                hit_sparse_assets.append(aid)
            else:
                eff_dist = dist
            eff_distances.append(eff_dist)
            reach_impact += c_phys * (gamma ** eff_dist)
            affected_assets.append(aid)
            if c_phys > max_c_phys:
                max_c_phys = c_phys

        in_deg = G.in_degree(node)
        centrality_mult = 1.0 + alpha * math.log(1.0 + in_deg)
        r_prop = (cvss_max / 10.0) * reach_impact * centrality_mult
        vcs_info = vcs_map.get(node, {})
        fixed_ver = str(G.edges[node, vuln_nodes[0]].get("fixed_version", "NO_FIX_AVAILABLE"))
        in_sparse = bool(hit_sparse_assets)
        ssvc_bucket = assign_ssvc_bucket(cvss_max, max_c_phys, fixed_ver, in_sparse_asset=in_sparse)
        reach_conf = "LOW_SPARSE_SBOM" if in_sparse else "HIGH_DECLARED_GRAPH"
        operator_warning = (
            f"Incomplete SBOM dependency links in {', '.join(sorted(hit_sparse_assets))} "
            f"(orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1)."
            if in_sparse
            else ""
        )

        results.append(
            {
                "purl": node,
                "package": str(data.get("name") or node),
                "installed_version": str(data.get("version") or "unknown"),
                "ecosystem": str(data.get("ecosystem") or "unknown"),
                "cve_id": str(top_vuln.get("cve_id")),
                "cve_summary": str(top_vuln.get("cve_summary") or ""),
                "severity": str(top_vuln.get("severity", "Unknown")),
                "cvss_max": round(cvss_max, 2),
                "fixed_version": fixed_ver,
                "total_cves_on_package": len(vuln_nodes),
                "all_cve_ids": [str(G.nodes[v]["cve_id"]) for v in vuln_nodes[:5]],
                "affected_assets": sorted(affected_assets),
                "sparse_assets": sorted(hit_sparse_assets),
                "reachability_confidence": reach_conf,
                "operator_warning": operator_warning,
                "max_physical_criticality": round(max_c_phys, 2),
                "min_hop_distance": int(min_hops),
                "effective_min_hop": int(min(eff_distances)),
                "in_degree": int(in_deg),
                "reach_impact": round(reach_impact, 4),
                "centrality_multiplier": round(centrality_mult, 4),
                "propagated_risk_score": round(r_prop, 4),
                "vcs_score": vcs_info.get("vcs_score", 0.0),
                "vcs_diffused_norm": vcs_info.get("r_diffused_norm", 0.0),
                "betweenness_norm": vcs_info.get("betweenness_norm", 0.0),
                "ssvc_bucket": ssvc_bucket,
                "dependency_paths": extract_two_hop_paths(G, asset_paths),
            }
        )

    # Assign comparative ranks for all three scoring methods
    for rank_idx, item in enumerate(
        sorted(results, key=lambda r: (-r["cvss_max"], r["purl"])), start=1
    ):
        item["cvss_rank"] = rank_idx
    for rank_idx, item in enumerate(
        sorted(results, key=lambda r: (-r["vcs_score"], -r["cvss_max"], r["purl"])), start=1
    ):
        item["vcs_rank"] = rank_idx

    # Deterministic descending sort by R_prop(p)
    results.sort(
        key=lambda r: (
            -r["propagated_risk_score"],
            -r["cvss_max"],
            -r["max_physical_criticality"],
            r["purl"],
        )
    )
    for idx, item in enumerate(results, start=1):
        item["rank"] = idx
    return results


def _spearman_rho(ranks_a: list[int], ranks_b: list[int]) -> float:
    """Compute Spearman rank correlation without requiring SciPy."""
    n = len(ranks_a)
    if n < 2:
        return 0.0
    d_sq_sum = sum((a - b) ** 2 for a, b in zip(ranks_a, ranks_b))
    return round(1.0 - (6.0 * d_sq_sum) / (n * (n * n - 1)), 4)


def compare_vs_cvss_baseline(
    ranked_risks: list[dict[str, Any]],
    top_k: int = 15,
    low_c_phys_threshold: float = 0.50,
) -> dict[str, Any]:
    """Compare R_prop, DG-VCP VCS, and naive CVSS-only rankings side-by-side."""
    cvss_ranked = sorted(ranked_risks, key=lambda r: (-r["cvss_max"], r["purl"]))
    vcs_ranked = sorted(ranked_risks, key=lambda r: (-r["vcs_score"], -r["cvss_max"], r["purl"]))

    crit_high_all = [r for r in ranked_risks if r["cvss_max"] >= 7.0]
    low_cphys_crit_high = [
        r for r in crit_high_all if r["max_physical_criticality"] <= low_c_phys_threshold
    ]

    rprop_topk = ranked_risks[:top_k]
    vcs_topk = vcs_ranked[:top_k]
    cvss_topk = cvss_ranked[:top_k]

    rprop_low_in_topk = sum(
        1 for r in rprop_topk if r["max_physical_criticality"] <= low_c_phys_threshold
    )
    vcs_low_in_topk = sum(
        1 for r in vcs_topk if r["max_physical_criticality"] <= low_c_phys_threshold
    )
    cvss_low_in_topk = sum(
        1 for r in cvss_topk if r["max_physical_criticality"] <= low_c_phys_threshold
    )

    deprioritised_low_crit_high = len(low_cphys_crit_high) - rprop_low_in_topk
    alert_fatigue_reduction_pct = (
        round(100.0 * deprioritised_low_crit_high / len(crit_high_all), 2)
        if crit_high_all
        else 0.0
    )

    def _tier_breakdown(items: list[dict[str, Any]]) -> dict[str, int]:
        counts: Counter[str] = Counter()
        for r in items:
            c = r["max_physical_criticality"]
            if c >= 0.75:
                counts["control_conduit (>=0.75)"] += 1
            elif c >= 0.50:
                counts["operations_l3 (0.50)"] += 1
            else:
                counts["readonly_hmi (<=0.25)"] += 1
        return dict(counts)

    rprop_set = {r["purl"] for r in rprop_topk}
    vcs_set = {r["purl"] for r in vcs_topk}
    cvss_set = {r["purl"] for r in cvss_topk}

    ssvc_counts = dict(Counter(r.get("ssvc_bucket", "Track") for r in ranked_risks))

    return {
        "top_k": top_k,
        "total_vulnerable_packages": len(ranked_risks),
        "total_crit_high_packages": len(crit_high_all),
        "low_criticality_crit_high_packages": len(low_cphys_crit_high),
        "deprioritised_low_crit_high_count": deprioritised_low_crit_high,
        "alert_fatigue_reduction_pct": alert_fatigue_reduction_pct,
        "top_k_low_criticality_rprop": rprop_low_in_topk,
        "top_k_low_criticality_vcs": vcs_low_in_topk,
        "top_k_low_criticality_cvss_only": cvss_low_in_topk,
        "top_k_mean_c_phys_rprop": round(
            sum(r["max_physical_criticality"] for r in rprop_topk) / len(rprop_topk), 3
        ) if rprop_topk else 0.0,
        "top_k_mean_c_phys_vcs": round(
            sum(r["max_physical_criticality"] for r in vcs_topk) / len(vcs_topk), 3
        ) if vcs_topk else 0.0,
        "top_k_mean_c_phys_cvss_only": round(
            sum(r["max_physical_criticality"] for r in cvss_topk) / len(cvss_topk), 3
        ) if cvss_topk else 0.0,
        "top_k_overlap_rprop_vs_vcs": len(rprop_set & vcs_set),
        "top_k_overlap_rprop_vs_cvss": len(rprop_set & cvss_set),
        "top_k_overlap_vcs_vs_cvss": len(vcs_set & cvss_set),
        "spearman_rprop_vs_vcs": _spearman_rho(
            [r["rank"] for r in ranked_risks], [r["vcs_rank"] for r in ranked_risks]
        ),
        "spearman_rprop_vs_cvss": _spearman_rho(
            [r["rank"] for r in ranked_risks], [r["cvss_rank"] for r in ranked_risks]
        ),
        "spearman_vcs_vs_cvss": _spearman_rho(
            [r["vcs_rank"] for r in ranked_risks], [r["cvss_rank"] for r in ranked_risks]
        ),
        "ssvc_bucket_counts": ssvc_counts,
        "top_k_tier_breakdown_rprop": _tier_breakdown(rprop_topk),
        "top_k_tier_breakdown_vcs": _tier_breakdown(vcs_topk),
        "top_k_tier_breakdown_cvss_only": _tier_breakdown(cvss_topk),
    }


def compute_graph_stats(G: nx.DiGraph) -> dict[str, Any]:
    """Compute topology diagnostics (adapted from my GraphRAG diagnostics pattern)."""
    node_types = Counter(d.get("node_type", "Unknown") for _, d in G.nodes(data=True))
    edge_types = Counter(d.get("edge_type", "Unknown") for _, _, d in G.edges(data=True))
    edge_sources = Counter(d.get("edge_source", "unspecified") for _, _, d in G.edges(data=True))
    pkg_in_degrees = sorted(
        [(n, G.in_degree(n)) for n, d in G.nodes(data=True) if d.get("node_type") == "Package"],
        key=lambda x: (-x[1], x[0]),
    )
    return {
        "num_nodes": G.number_of_nodes(),
        "num_edges": G.number_of_edges(),
        "node_counts_by_type": dict(node_types),
        "edge_counts_by_type": dict(edge_types),
        "edge_counts_by_source": dict(edge_sources),
        "weakly_connected_components": (
            nx.number_weakly_connected_components(G) if G.number_of_nodes() else 0
        ),
        "top_in_degree_hubs": [
            {"package": G.nodes[n].get("name", n), "purl": n, "in_degree": deg}
            for n, deg in pkg_in_degrees[:5]
        ],
    }


def run_gamma_ablation(
    G: nx.DiGraph,
    gammas: tuple[float, ...] = (0.5, 0.7, 0.85),
    alpha: float = 0.15,
    vcs_lambda: float = 0.70,
    sparse_assets: set[str] | None = None,
    top_k: int = 10,
) -> dict[str, Any]:
    """Run a 3-value hop-decay sensitivity ablation on gamma in {0.5, 0.7, 0.85}."""
    by_gamma: dict[str, list[dict[str, Any]]] = {}
    ranks_by_gamma: dict[str, dict[str, int]] = {}

    for g_val in gammas:
        key = f"{g_val:.2f}"
        ranked = compute_risk_scores(
            G,
            gamma=g_val,
            alpha=alpha,
            vcs_lambda=vcs_lambda,
            sparse_assets=sparse_assets,
        )
        by_gamma[key] = ranked
        ranks_by_gamma[key] = {r["purl"]: r["rank"] for r in ranked}

    ref_key = f"{max(gammas):.2f}"
    ref_top_k = by_gamma[ref_key][:top_k]
    ref_set = {r["purl"] for r in ref_top_k}

    summary: dict[str, Any] = {}
    for g_val in gammas:
        key = f"{g_val:.2f}"
        curr_top_k = by_gamma[key][:top_k]
        curr_set = {r["purl"] for r in curr_top_k}
        shifts = []
        for r in ref_top_k:
            new_rank = ranks_by_gamma[key].get(r["purl"], -1)
            if new_rank != r["rank"]:
                shifts.append(
                    {
                        "package": r["package"],
                        "purl": r["purl"],
                        "ref_rank": r["rank"],
                        "new_rank": new_rank,
                        "delta": new_rank - r["rank"],
                    }
                )
        summary[key] = {
            "top_k_overlap_vs_ref": len(curr_set & ref_set),
            "spearman_vs_ref": _spearman_rho(
                [ranks_by_gamma[ref_key][r["purl"]] for r in by_gamma[ref_key]],
                [ranks_by_gamma[key][r["purl"]] for r in by_gamma[ref_key]],
            ),
            "rank_shifts_in_ref_top_k": shifts,
            "top_k_packages": [
                {
                    "rank": r["rank"],
                    "package": r["package"],
                    "cve_id": r["cve_id"],
                    "score": r["propagated_risk_score"],
                }
                for r in curr_top_k
            ],
        }
    return {"gammas": list(gammas), "reference_gamma": max(gammas), "top_k": top_k, "results": summary}


def save_graph(G: nx.DiGraph, filepath: Path = DEFAULT_GRAPH_PATH) -> Path:
    """Persist the directed cyber-physical graph to JSON via node-link format."""
    filepath.parent.mkdir(parents=True, exist_ok=True)
    # Convert edge `containers` sets to sorted lists so JSON serialisation works cleanly
    serialisable = G.copy()
    for _, _, edata in serialisable.edges(data=True):
        if isinstance(edata.get("containers"), set):
            edata["containers"] = sorted(edata["containers"])
    payload = {
        "stats": compute_graph_stats(G),
        "graph": nx.node_link_data(serialisable, edges="links"),
    }
    filepath.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return filepath


def main() -> int:
    G, hyperparams, orphan_report = build_cyber_physical_graph()
    gamma = float(hyperparams.get("hop_decay_gamma", 0.85))
    alpha = float(hyperparams.get("centrality_alpha", 0.15))
    vcs_lambda = float(hyperparams.get("vcs_lambda", 0.70))

    sparse_asset_ids = {
        aid for aid, info in orphan_report.items() if info.get("sparse_warning")
    }
    stats = compute_graph_stats(G)
    ranked = compute_risk_scores(
        G,
        gamma=gamma,
        alpha=alpha,
        vcs_lambda=vcs_lambda,
        sparse_assets=sparse_asset_ids,
    )
    baseline = compare_vs_cvss_baseline(ranked, top_k=15)
    gamma_ablation = run_gamma_ablation(
        G,
        gammas=(0.5, 0.7, 0.85),
        alpha=alpha,
        vcs_lambda=vcs_lambda,
        sparse_assets=sparse_asset_ids,
        top_k=10,
    )
    cvss_top_10 = sorted(ranked, key=lambda r: (-r["cvss_max"], r["purl"]))[:10]

    vuln_audit = G.graph.get("vuln_attachment_audit", {})
    DEFAULT_OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    output_payload = {
        "hyperparameters": {"gamma": gamma, "alpha": alpha, "vcs_lambda": vcs_lambda},
        "sparse_assets_applied": sorted(sparse_asset_ids),
        "orphan_ratio_checks": orphan_report,
        "vuln_attachment_audit": vuln_audit,
        "gamma_ablation_top10": gamma_ablation,
        "graph_stats": stats,
        "baseline_comparison": baseline,
        "top_15_risks": ranked[:15],
        "top_10_cvss_only": cvss_top_10,
        "top_15_vcs": sorted(ranked, key=lambda r: (-r["vcs_score"], -r["cvss_max"], r["purl"]))[:15],
        "all_ranked_count": len(ranked),
    }
    DEFAULT_OUTPUT_PATH.write_text(json.dumps(output_payload, indent=2), encoding="utf-8")
    save_graph(G, DEFAULT_GRAPH_PATH)

    print("=== Open-World Orphan Ratio Check (arXiv:2607.22140, threshold rho > 0.5) ===")
    print(f"{'Asset ID':18s} {'Nodes':>6s} {'Edges':>6s} {'Orphans':>8s} {'rho(S)':>8s} {'Fallback':>9s} {'Status'}")
    print("-" * 78)
    for aid, info in orphan_report.items():
        print(
            f"{aid:18s} {info['num_nodes']:6d} {info['num_edges']:6d} "
            f"{info['orphan_nodes']:8d} {info['orphan_ratio']:8.4f} "
            f"{info.get('fallback_edges_added', 0):9d} {info['trust_status']}"
        )

    print("\n=== EdgeSBOM-Triage Step 2: Cyber-Physical Graph Summary ===")
    print(f"Nodes: {stats['num_nodes']} {stats['node_counts_by_type']}")
    print(f"Edges: {stats['num_edges']} {stats['edge_counts_by_type']}")
    print(f"Edge Sources: {stats['edge_counts_by_source']}")
    if vuln_audit:
        print(
            "Vuln Attach Check          : "
            f"attached={vuln_audit['attached_has_vuln_edges']} "
            f"vs unique_pairs={vuln_audit['unique_pkg_cve_pairs']} "
            f"(raw_matches={vuln_audit['raw_grype_matches']}, match={vuln_audit['counts_match']})"
        )
        print("=== Sample Missing-Fix Entries (NO_FIX_AVAILABLE) ===")
        for ex in vuln_audit.get("missing_fix_examples", [])[:5]:
            print(
                f"  - [{ex['asset_id']}] {ex['package']}@{ex['version']} "
                f"| {ex['cve_id']} ({ex['severity']}, CVSS={ex['cvss']:.1f}) -> {ex['fixed_version']}"
            )
    print(f"Vulnerable Packages Ranked : {baseline['total_vulnerable_packages']}")
    print(f"Crit/High Packages (>=7.0) : {baseline['total_crit_high_packages']}")
    print(f"Alert Fatigue Reduction    : {baseline['alert_fatigue_reduction_pct']}%")
    print(
        f"Top-15 Mean C_phys         : R_prop={baseline['top_k_mean_c_phys_rprop']} "
        f"| VCS={baseline['top_k_mean_c_phys_vcs']} "
        f"| CVSS-only={baseline['top_k_mean_c_phys_cvss_only']}"
    )
    print(
        f"Top-15 Low-C_phys Alerts   : R_prop={baseline['top_k_low_criticality_rprop']} "
        f"| VCS={baseline['top_k_low_criticality_vcs']} "
        f"| CVSS-only={baseline['top_k_low_criticality_cvss_only']}"
    )
    print(
        f"Top-15 Overlap             : R_prop&VCS={baseline['top_k_overlap_rprop_vs_vcs']}/15 "
        f"| R_prop&CVSS={baseline['top_k_overlap_rprop_vs_cvss']}/15 "
        f"| VCS&CVSS={baseline['top_k_overlap_vcs_vs_cvss']}/15"
    )
    print(
        f"Spearman Rank Correlation  : R_prop/VCS={baseline['spearman_rprop_vs_vcs']} "
        f"| R_prop/CVSS={baseline['spearman_rprop_vs_cvss']} "
        f"| VCS/CVSS={baseline['spearman_vcs_vs_cvss']}"
    )
    print(f"SSVC Decision Buckets      : {baseline['ssvc_bucket_counts']}")
    print("\n=== Top-10 Comparison: R_prop vs DG-VCP VCS vs CVSS-Only ===")
    print(f"{'#':>2s} {'R_prop':>7s} {'VCS':>6s} {'V#':>3s} {'C#':>3s} {'SSVC':6s} {'Conf':8s} {'CVSS':>5s} {'Package':18s} {'Assets'}")
    print("-" * 112)
    for r in ranked[:10]:
        assets_str = ",".join(r["affected_assets"])
        conf_short = "LOW_SPR" if r["reachability_confidence"] == "LOW_SPARSE_SBOM" else "HIGH"
        print(
            f"{r['rank']:2d} {r['propagated_risk_score']:7.4f} {r['vcs_score']:6.4f} "
            f"{r['vcs_rank']:3d} {r['cvss_rank']:3d} {r['ssvc_bucket']:6s} {conf_short:8s} "
            f"{r['cvss_max']:5.1f} {r['package'][:18]:18s} {assets_str}"
        )

    print("\n=== Gamma Sensitivity Ablation (Top-10 Stability: gamma in {0.50, 0.70, 0.85}) ===")
    for g_key, g_info in gamma_ablation["results"].items():
        shifts_str = (
            ", ".join(f"{s['package']}({s['ref_rank']}->{s['new_rank']})" for s in g_info["rank_shifts_in_ref_top_k"])
            if g_info["rank_shifts_in_ref_top_k"]
            else "none"
        )
        print(
            f"  gamma={g_key} | overlap={g_info['top_k_overlap_vs_ref']}/10 "
            f"| Spearman={g_info['spearman_vs_ref']:.4f} | shifts vs 0.85: {shifts_str}"
        )

    print("\n=== Top-10 Path Comparison: R_prop vs CVSS-Only ===")
    for idx in range(min(10, len(ranked))):
        rp = ranked[idx]
        cv = cvss_top_10[idx]
        rp_path = rp["dependency_paths"][0] if rp["dependency_paths"] else "none"
        cv_path = cv["dependency_paths"][0] if cv["dependency_paths"] else "none"
        print(
            f"  #{idx+1:2d} R_prop: {rp['package']} ({rp['cve_id']}, CVSS={rp['cvss_max']:.1f}) | {rp_path}\n"
            f"      CVSS  : {cv['package']} ({cv['cve_id']}, CVSS={cv['cvss_max']:.1f}) | {cv_path}"
        )
    print(f"\n[OK] Saved {DEFAULT_OUTPUT_PATH}")
    print(f"[OK] Saved {DEFAULT_GRAPH_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
