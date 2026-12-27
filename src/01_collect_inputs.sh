#!/usr/bin/env bash
# ==============================================================================
# Step 1 (Input Layer — Run Once Online): Collect Syft SBOMs & Grype Vuln JSONs
# ==============================================================================
# Installs Anchore `syft` and `grype` strictly into `./bin` (no root/global
# installs) and exports static Software Bill of Materials (SBOM) and
# vulnerability JSON snapshots for the 5 pinned industrial edge containers in
# `data/asset_profiles.json`.
#
# Authorship note: All architectural decisions are mine; I used AI to polish
# comments and look up less common syntax.
#
# Usage:
#   bash src/01_collect_inputs.sh --smoke-test   # Smoke-test eclipse-mosquitto:2.0.18
#   bash src/01_collect_inputs.sh                # Scan all 5 containers (reuses existing SBOMs)
#   bash src/01_collect_inputs.sh --force        # Re-extract SBOMs and re-scan Grype reports
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
BIN_DIR="${PROJECT_ROOT}/bin"
SBOM_DIR="${PROJECT_ROOT}/data/sboms"
VULN_DIR="${PROJECT_ROOT}/data/vulns"
ASSETS_JSON="${PROJECT_ROOT}/data/asset_profiles.json"

export PATH="${BIN_DIR}:${PATH}"
mkdir -p "${BIN_DIR}" "${SBOM_DIR}" "${VULN_DIR}"

SMOKE_TEST=false
FORCE=false
for arg in "$@"; do
  case "${arg}" in
    --smoke-test) SMOKE_TEST=true ;;
    --force) FORCE=true ;;
  esac
done

# 1. Install Syft strictly into ./bin if missing
if ! command -v syft >/dev/null 2>&1; then
  echo "[INSTALL] Installing Anchore syft into ${BIN_DIR}..."
  curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b "${BIN_DIR}"
fi

# 2. Install Grype strictly into ./bin if missing
if ! command -v grype >/dev/null 2>&1; then
  echo "[INSTALL] Installing Anchore grype into ${BIN_DIR}..."
  curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b "${BIN_DIR}"
fi

echo "[INFO] syft  : $(syft version | awk '/^Version:/ {print $2}')"
echo "[INFO] grype : $(grype version | awk '/^Version:/ {print $2}')"

# 3. Extract CycloneDX 1.5 SBOMs and scan with Grype via `sbom:` input
python3 - "${ASSETS_JSON}" "${SMOKE_TEST}" <<'PY' | while IFS=$'\t' read -r asset_id image sbom_file vuln_file; do
import json, sys
assets = json.load(open(sys.argv[1], "r", encoding="utf-8"))["assets"]
smoke = sys.argv[2].lower() == "true"
if smoke:
    assets = [a for a in assets if a["asset_id"] == "mqtt-broker"]
for a in assets:
    print(f"{a['asset_id']}\t{a['image']}\t{a['sbom_filename']}\t{a['vuln_filename']}")
PY
  sbom_path="${SBOM_DIR}/${sbom_file}"
  vuln_path="${VULN_DIR}/${vuln_file}"

  if [[ "${FORCE}" == "true" || ! -s "${sbom_path}" ]]; then
    echo "[SYFT]  ${asset_id} -> registry:${image}"
    # Pin CycloneDX 1.5 (Grype-compatible; avoids newer Syft defaulting to 1.7)
    # and never pass --enrich so no external enrichment calls are made.
    SYFT_CHECK_FOR_APP_UPDATE=false syft "registry:${image}" -o "cyclonedx-json@1.5=${sbom_path}"
  else
    echo "[SKIP]  SBOM exists: ${sbom_path} (use --force to regenerate)"
  fi

  if [[ "${FORCE}" == "true" || ! -s "${vuln_path}" ]]; then
    echo "[GRYPE] ${asset_id} -> sbom:${sbom_file}"
    GRYPE_CHECK_FOR_APP_UPDATE=false grype "sbom:${sbom_path}" -o json --file "${vuln_path}"
  else
    echo "[SKIP]  Grype report exists: ${vuln_path} (use --force to rescan)"
  fi
done

# 4. Print summary table of packages, dependencies, and raw CVEs per container
echo ""
python3 - "${ASSETS_JSON}" "${SBOM_DIR}" "${VULN_DIR}" "${SMOKE_TEST}" <<'PY'
import json, os, sys
assets = json.load(open(sys.argv[1], "r", encoding="utf-8"))["assets"]
sbom_dir, vuln_dir = sys.argv[2], sys.argv[3]
smoke = sys.argv[4].lower() == "true"
if smoke:
    assets = [a for a in assets if a["asset_id"] == "mqtt-broker"]

print(f"{'Asset ID':20s} {'C_phys':>6s} {'Packages':>9s} {'Deps':>7s} {'Raw CVEs':>9s} {'Crit/High':>10s} {'With Fix':>9s}")
print("-" * 78)
tot_pkg = tot_dep = tot_cve = tot_ch = tot_fix = 0
for a in assets:
    sp = os.path.join(sbom_dir, a["sbom_filename"])
    vp = os.path.join(vuln_dir, a["vuln_filename"])
    pkgs = deps = cves = ch = with_fix = 0
    if os.path.isfile(sp):
        sd = json.load(open(sp, "r", encoding="utf-8"))
        pkgs = sum(1 for c in sd.get("components", []) if c.get("purl"))
        deps = len(sd.get("dependencies", []))
    if os.path.isfile(vp):
        vd = json.load(open(vp, "r", encoding="utf-8"))
        matches = vd.get("matches", [])
        cves = len(matches)
        for m in matches:
            v = m.get("vulnerability", {})
            if v.get("severity") in ("Critical", "High"):
                ch += 1
            if v.get("fix", {}).get("versions"):
                with_fix += 1
    tot_pkg += pkgs; tot_dep += deps; tot_cve += cves; tot_ch += ch; tot_fix += with_fix
    print(f"{a['asset_id']:20s} {a['c_phys']:6.2f} {pkgs:9d} {deps:7d} {cves:9d} {ch:10d} {with_fix:9d}")
print("-" * 78)
print(f"{'TOTAL':20s} {'':>6s} {tot_pkg:9d} {tot_dep:7d} {tot_cve:9d} {tot_ch:10d} {tot_fix:9d}")
PY

echo "[DONE] Step 1 input collection complete."
