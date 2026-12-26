"""Step 2 (Offline Ingestion Phase): Build local SQLite vulnerability DB & match SBOMs.

Ingests bulk dumps from:
  - OSV.dev (PyPI, npm, Alpine, Debian, Go)
  - CISA Known Exploited Vulnerabilities (KEV) catalog
  - FIRST.org EPSS daily scores

Builds `data/vuln_db/offline_vulns.db` with indexed tables (`vulns`, `kev`, `epss`)
and matches all CycloneDX 1.5 SBOM components offline to produce
`data/vuln_db/matched_vulns.json`.

Status: Scaffolded (to be implemented in Step 2, Hours 2–4).
"""

from __future__ import annotations


def main() -> int:
    raise NotImplementedError("Step 2 (`02_build_vuln_db.py`) will be implemented after Step 1 SBOM collection.")


if __name__ == "__main__":
    raise SystemExit(main())
