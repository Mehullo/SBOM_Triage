# Remediation Checklist — Rank #15 (GHSA-fjxv-7rqg-78g4)

- **Model:** `Qwen3.5-4B-Q4_K_M (text-only)` (CPU-only, `n_gpu_layers=0`, `n_threads=8`)
- **Package:** `form-data` (installed `4.0.0`, fix `4.0.4`)
- **Affected Assets:** plc-gateway
- **Schema Valid:** `True` | **Context Tokens:** `246` | **TTFT:** `17.9338s` | **Total:** `39.8533s` | **Gen Speed:** `10.45 tok/s` | **Peak RSS:** `4.3306 GB`
- **Online-Command Violations:** `None`

## Operational Impact
The form-data vulnerability in the PLC gateway allows remote attackers to execute arbitrary code via crafted multipart requests. This could compromise the control bridge, disrupting automated machinery and safety interlocks.

## Offline Upgrade Steps
1. Pin form-data to version 4.0.4 in the isolated staging build host's package manifest.
2. Rebuild the PLC gateway container image on the air-gapped build server and verify the SHA-256 checksum.
3. Transfer the signed image archive to the PLC gateway and restart the service during a scheduled maintenance window.
4. airgapped_mitigation[

## Air-Gapped Mitigations
1. Restrict the PLC gateway to its dedicated OT VLAN and allowlist only essential controller ports.
2. Enable strict input validation and rate limiting on the gateway's HTTP endpoints to prevent exploitation.
3. Monitor gateway logs for unexpected restarts or anomalous request patterns indicative of an attack.

## Input 2-Hop Subgraph Context
```text
ALERT RANK: #15 | SSVC: Act
CVE_ID: GHSA-fjxv-7rqg-78g4 (Severity: Critical, CVSS: 9.4)
PACKAGE: form-data | INSTALLED_VERSION: 4.0.0 | ECOSYSTEM: npm
FIXED_VERSION: 4.0.4
PROPAGATED_RISK_SCORE: 0.8821 | DIRECT_DEPENDENTS (in_degree): 1
AFFECTED_ASSETS (exact IDs): plc-gateway
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> form-data@4.0.0
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.
```
