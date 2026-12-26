#!/usr/bin/env bash
# ==============================================================================
# Step 1 (Offline Ingestion Phase): Collect CycloneDX 1.5 JSON SBOMs via Syft
# ==============================================================================
# Uses `syft registry:<image>` so container layers are scanned directly from
# public registries without requiring root privileges or a local Docker daemon.
#
# Usage:
#   bash src/01_collect_sboms.sh --smoke-test   # Test 1 container (alpine:3.18.4)
#   bash src/01_collect_sboms.sh                # Extract all 8 v1.0 edge SBOMs
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SBOM_DIR="${PROJECT_ROOT}/data/sboms"
ASSETS_JSON="${PROJECT_ROOT}/data/asset_profiles.json"

export PATH="${PROJECT_ROOT}/bin:${PATH}"

mkdir -p "${SBOM_DIR}"

if ! command -v syft >/dev/null 2>&1; then
  echo "[ERROR] 'syft' not found on PATH (${PROJECT_ROOT}/bin)." >&2
  echo "Install into sandbox bin/ first:" >&2
  echo "  curl -sSfL https://raw.githubusercontent.com/anchore/syft/main/install.sh | sh -s -- -b \"${PROJECT_ROOT}/bin\"" >&2
  exit 1
fi

SMOKE_TEST=false
if [[ "${1:-}" == "--smoke-test" ]]; then
  SMOKE_TEST=true
fi

echo "[INFO] Syft version: $(syft version | head -n 1)"
echo "[INFO] Output directory: ${SBOM_DIR}"

python3 - "${ASSETS_JSON}" "${SMOKE_TEST}" <<'PY' | while IFS=$'\t' read -r asset_id image filename; do
import json, sys
assets = json.load(open(sys.argv[1], "r", encoding="utf-8"))["assets"]
smoke = sys.argv[2].lower() == "true"
if smoke:
    assets = [a for a in assets if a["asset_id"] == "embedded-linux-base"]
for a in assets:
    print(f"{a['asset_id']}\t{a['image']}\t{a['sbom_filename']}")
PY
  out_file="${SBOM_DIR}/${filename}"
  echo "[SCAN] ${asset_id} -> registry:${image}"
  syft "registry:${image}" -o "cyclonedx-json@1.5=${out_file}"
  echo "[OK]   Saved ${out_file} ($(du -h "${out_file}" | cut -f1))"
done

echo "[DONE] SBOM collection complete."
