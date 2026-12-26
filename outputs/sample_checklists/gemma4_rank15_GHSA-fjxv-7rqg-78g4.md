# Remediation Checklist — Rank #15 (GHSA-fjxv-7rqg-78g4)

- **Model:** `Gemma-4-E4B-it-Q4_K_M (text-only)` (CPU-only, `n_gpu_layers=0`, `n_threads=8`)
- **Package:** `form-data` (installed `4.0.0`, fix `4.0.4`)
- **Affected Assets:** plc-gateway
- **Schema Valid:** `True` | **Context Tokens:** `251` | **TTFT:** `13.5603s` | **Total:** `45.9989s` | **Gen Speed:** `7.71 tok/s` | **Peak RSS:** `7.3684 GB`
- **Online-Command Violations:** `None`

## Operational Impact
This vulnerability exists within the PLC Gateway, which manages critical control bridge functions. Exploitation could lead to unauthorized control or disruption of manufacturing processes. Immediate action is required to maintain operational integrity.

## Offline Upgrade Steps
1. Isolate the build environment and update the npm dependency to form-data@4.0.4 on a staging host.
2. Build the application image offline, ensuring the new dependency is correctly integrated and tested.
3. Transfer the verified, signed image offline and deploy it to the plc-gateway during a scheduled outage.

## Air-Gapped Mitigations
1. Implement strict firewall rules on the plc-gateway to limit ingress/egress traffic to only necessary control protocols.
2. Monitor the gateway for any unusual process activity or unexpected network connections.
3. If possible, temporarily disable non-essential services running on the gateway until patching is complete.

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
