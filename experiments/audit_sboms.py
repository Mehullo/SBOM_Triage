"""Print exact 5-row Step 1 summary table and verify zero empty SBOM/Grype files."""

from __future__ import annotations

import json
from pathlib import Path

ASSETS_PATH = Path("data/asset_profiles.json")
SBOM_DIR = Path("data/sboms")
VULN_DIR = Path("data/vulns")


def main() -> int:
    data = json.loads(ASSETS_PATH.read_text(encoding="utf-8"))
    assets = data["assets"]
    assert len(assets) == 5, f"Expected 5 assets, got {len(assets)}"

    print(f"{'Asset ID':18s} {'Packages':>8s} {'Edges':>7s} {'Raw CVEs':>9s} {'Crit/High':>10s} {'SBOM (B)':>11s} {'Grype (B)':>11s} {'OK?'}")
    print("-" * 86)

    tot_pkg = tot_edge = tot_cve = tot_ch = 0
    empty_files = []

    for a in assets:
        sp = SBOM_DIR / a["sbom_filename"]
        vp = VULN_DIR / a["vuln_filename"]

        sbom_sz = sp.stat().st_size if sp.is_file() else 0
        vuln_sz = vp.stat().st_size if vp.is_file() else 0
        if sbom_sz == 0:
            empty_files.append(str(sp))
        if vuln_sz == 0:
            empty_files.append(str(vp))

        sd = json.loads(sp.read_text(encoding="utf-8"))
        vd = json.loads(vp.read_text(encoding="utf-8"))

        # Count purl packages and actual declared Package->Package edges
        pkgs = sum(1 for c in sd.get("components", []) if c.get("purl"))
        edges = sum(len(d.get("dependsOn") or []) for d in sd.get("dependencies", []))
        matches = vd.get("matches", [])
        cves = len(matches)
        ch = sum(1 for m in matches if (m.get("vulnerability") or {}).get("severity") in ("Critical", "High"))

        tot_pkg += pkgs
        tot_edge += edges
        tot_cve += cves
        tot_ch += ch
        status = "OK" if (sbom_sz > 0 and vuln_sz > 0) else "EMPTY"
        print(f"{a['asset_id']:18s} {pkgs:8d} {edges:7d} {cves:9d} {ch:10d} {sbom_sz:11,d} {vuln_sz:11,d} {status}")

    print("-" * 86)
    print(f"{'TOTAL':18s} {tot_pkg:8d} {tot_edge:7d} {tot_cve:9d} {tot_ch:10d}")
    print(f"\nEmpty or missing files: {len(empty_files)}")
    if empty_files:
        for f in empty_files:
            print("  -", f)
        return 1

    print("\n=== Join-Key Verification: 3 Matched Packages (plc-gateway) ===")
    sd = json.loads((SBOM_DIR / "plc-gateway.cdx.json").read_text(encoding="utf-8"))
    vd = json.loads((VULN_DIR / "plc-gateway.grype.json").read_text(encoding="utf-8"))
    by_nv = {(c.get("name"), c.get("version")): c for c in sd.get("components", []) if c.get("purl")}
    shown = set()
    for m in vd.get("matches", []):
        a = m.get("artifact") or {}
        key = (a.get("name"), a.get("version"))
        if key in by_nv and key not in shown:
            c = by_nv[key]
            shown.add(key)
            ref = c.get("bom-ref", "")
            spurl = c.get("purl", "")
            gpurl = a.get("purl", "")
            s_norm = spurl.split("?", 1)[0]
            g_norm = gpurl.split("?", 1)[0]
            print(f"  {key[0]}@{key[1]}")
            print(f"    syft bom-ref    : {ref}")
            print(f"    syft purl       : {spurl}")
            print(f"    grype purl      : {gpurl}")
            print(f"    bom-ref == purl : {ref == gpurl} | norm_purl match : {s_norm == g_norm}")
        if len(shown) >= 3:
            break
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
