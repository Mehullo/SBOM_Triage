"""Step 3 (Air-Gapped Triage Phase — ZERO NETWORK CALLS): Cyber-physical graph risk scoring.

Constructs a directed heterogeneous graph G = (V, E) in NetworkX:
  - Nodes: Asset (C_phys), Package (purl), Vulnerability (CVE/OSV)
  - Edges: Asset -> Package (RUNS), Package -> Package (DEPENDS_ON), Package -> Vuln (HAS_VULN)

Computes:
  - Base exploitability S(v) = 0.40*(CVSS/10) + 0.35*EPSS + 0.25*KEV
  - Propagated risk R_prop(p) = S_max(p) * sum_{a in Reach(p)} [C_phys(a) * gamma^d(a,p)] * (1 + alpha*ln(1 + deg_in(p)))

Exports Top-K rankings, CVSS-only baseline comparison, topology stats, and
self-contained `outputs/triage_explorer.html`.

Status: Scaffolded (to be implemented in Step 3, Hours 4–7).
"""

from __future__ import annotations


def main() -> int:
    raise NotImplementedError("Step 3 (`03_graph_risk.py`) will be implemented after Step 2 offline DB matching.")


if __name__ == "__main__":
    raise SystemExit(main())
