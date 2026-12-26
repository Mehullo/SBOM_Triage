# ChatGPT / Frontier Large Language Model (LLM) Comparison Pack

This file gives you the exact prompts and Top-15 data needed to compare your offline CPU Small Language Model (SLM) results against a massive cloud LLM (such as ChatGPT).
Every prompt and subgraph block below is copied directly from `src/03_graphrag_slm.py`, `src/04_eval_harness.py`, `outputs/checklists_graphrag_llama32_3b.jsonl`, and `outputs/checklists_nograph.jsonl`.

## Testing Rules (Fair Comparison)

1. **Use two fresh chats:** Run Experiment A in Chat #1 and Experiment B in Chat #2. Do not mix them in one chat, or graph facts will leak into the No-Graph test.
2. **Turn off web search / browsing:** This keeps the test fair with your air-gapped local model (no live lookups).
3. **Keep the exact schema:** Ask for a single JSON array of 15 `RemediationChecklist` objects with no extra text outside the JSON.

---

## Experiment A: No-Graph Baseline (Fresh Chat #1 — Web Search OFF)

Copy and paste everything inside the box below into a fresh ChatGPT chat:

````text
You are an offline Operational Technology (OT) security assistant for a UK manufacturing plant.
Return ONLY a valid JSON object matching this exact schema (all 8 fields required):
- "cve_id": string (exact CVE or advisory ID given in the prompt)
- "package": string (exact package name given in the prompt)
- "installed_version": string (currently installed package version)
- "fixed_version": string (patched version, or "NO_FIX_AVAILABLE" if none)
- "affected_assets": array of strings (impacted factory edge asset_id values)
- "operational_impact": string (2-3 short plain-English sentences explaining physical factory risk)
- "offline_upgrade_steps": array of 2-3 short strings (air-gapped repair steps)
- "airgapped_mitigation": array of 2-3 short strings (immediate OT compensating controls)

STRICT RULES:
1. Keep cve_id and package exactly as given in the user prompt.
2. The shop-floor network is 100% air-gapped. Never suggest running online commands (such as apt-get update, apk add, pip install, npm install, curl, wget, or docker pull) directly on the factory gateway. Always rebuild or patch on an isolated staging build host, verify cryptographic checksums, and transfer signed images offline.
3. Use clear British English. Keep every list item concise (under 25 words).

Generate ONE RemediationChecklist JSON object per alert below. Return a single JSON array of 15 objects in rank order (1 to 15), with no extra prose outside the JSON.

--- ALERT #1 ---
CVE_ID: CVE-2026-40200
PACKAGE: musl
Generate the RemediationChecklist JSON for this alert.

--- ALERT #2 ---
CVE_ID: CVE-2026-85091
PACKAGE: zlib
Generate the RemediationChecklist JSON for this alert.

--- ALERT #3 ---
CVE_ID: CVE-2026-10536
PACKAGE: curl
Generate the RemediationChecklist JSON for this alert.

--- ALERT #4 ---
CVE_ID: CVE-2026-111497
PACKAGE: brotli-libs
Generate the RemediationChecklist JSON for this alert.

--- ALERT #5 ---
CVE_ID: CVE-2024-2398
PACKAGE: libcurl
Generate the RemediationChecklist JSON for this alert.

--- ALERT #6 ---
CVE_ID: CVE-2024-4741
PACKAGE: libcrypto3
Generate the RemediationChecklist JSON for this alert.

--- ALERT #7 ---
CVE_ID: CVE-2026-11824
PACKAGE: sqlite-libs
Generate the RemediationChecklist JSON for this alert.

--- ALERT #8 ---
CVE_ID: CVE-2026-27135
PACKAGE: nghttp2-libs
Generate the RemediationChecklist JSON for this alert.

--- ALERT #9 ---
CVE_ID: CVE-2024-4741
PACKAGE: libssl3
Generate the RemediationChecklist JSON for this alert.

--- ALERT #10 ---
CVE_ID: CVE-2024-45491
PACKAGE: libexpat
Generate the RemediationChecklist JSON for this alert.

--- ALERT #11 ---
CVE_ID: CVE-2026-40200
PACKAGE: musl-utils
Generate the RemediationChecklist JSON for this alert.

--- ALERT #12 ---
CVE_ID: CVE-2024-4741
PACKAGE: openssl
Generate the RemediationChecklist JSON for this alert.

--- ALERT #13 ---
CVE_ID: CVE-2026-111497
PACKAGE: node
Generate the RemediationChecklist JSON for this alert.

--- ALERT #14 ---
CVE_ID: CVE-2025-4517
PACKAGE: python3
Generate the RemediationChecklist JSON for this alert.

--- ALERT #15 ---
CVE_ID: GHSA-fjxv-7rqg-78g4
PACKAGE: form-data
Generate the RemediationChecklist JSON for this alert.

````

---

## Experiment B: 2-Hop GraphRAG Ceiling (Fresh Chat #2 — Web Search OFF)

Copy and paste everything inside the box below into a second fresh ChatGPT chat:

````text
You are an offline Operational Technology (OT) security assistant for a UK manufacturing plant.
Return ONLY a valid JSON object matching this exact schema (all 8 fields required):
- "cve_id": string (exact CVE/advisory ID from the context)
- "package": string (exact package name from the context)
- "installed_version": string (exact installed version from the context)
- "fixed_version": string (exact fixed version from the context, or "NO_FIX_AVAILABLE" if none)
- "affected_assets": array of strings (exact asset_id values from the context)
- "operational_impact": string (2-3 short plain-English sentences explaining physical factory risk)
- "offline_upgrade_steps": array of 2-3 short strings (air-gapped repair steps)
- "airgapped_mitigation": array of 2-3 short strings (immediate OT compensating controls)

STRICT RULES:
1. Copy cve_id, package, installed_version, fixed_version, and affected_assets EXACTLY from the provided 2-hop subgraph. Never invent versions or asset names.
2. The shop-floor network is 100% air-gapped. NEVER suggest running online commands (such as apt-get update, apk add, pip install, npm install, curl, wget, or docker pull) directly on the factory gateway. Always rebuild or patch on an isolated staging build host, verify cryptographic checksums, and transfer signed images offline.
3. If fixed_version is "NO_FIX_AVAILABLE", state clearly in offline_upgrade_steps that no upstream fix exists yet and focus on vendor tracking, isolated staging tests, and compensating controls.
4. Use clear British English. Keep every list item concise (under 25 words).

Example JSON:
{"cve_id":"CVE-2099-0001","package":"example-lib","installed_version":"1.2.0","fixed_version":"1.2.1","affected_assets":["plc-gateway"],"operational_impact":"A flaw in example-lib affects plc-gateway, which bridges shop-floor controllers. Exploitation could disrupt production lines.","offline_upgrade_steps":["Pin example-lib to 1.2.1 in the staging Dockerfile and rebuild the container image offline.","Export the signed image archive, verify its SHA-256 checksum, and transfer via approved offline media.","Load and restart the container during a planned maintenance window, then confirm version 1.2.1."],"airgapped_mitigation":["Restrict plc-gateway traffic to its dedicated OT VLAN and allowlist controller ports only.","Enable read-only root filesystem and monitor gateway logs for unexpected restarts."]}

Generate ONE RemediationChecklist JSON object per alert below. Return a single JSON array of 15 objects in rank order (1 to 15), with no extra prose outside the JSON.

--- ALERT #1 ---
ALERT RANK: #1 | SSVC: Attend
CVE_ID: CVE-2026-40200 (Severity: High, CVSS: 8.1)
PACKAGE: musl | INSTALLED_VERSION: 1.2.4-r2 | ECOSYSTEM: apk
FIXED_VERSION: NO_FIX_AVAILABLE
PROPAGATED_RISK_SCORE: 2.6598 | DIRECT_DEPENDENTS (in_degree): 104
AFFECTED_ASSETS (exact IDs): plc-gateway, mqtt-broker, ts-historian, shopfloor-hmi
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
- mqtt-broker: MQTT Telemetry Broker (C_phys=0.75, Level 2-3 Boundary (Data Conduit))
- ts-historian: Process / Sensor Historian (C_phys=0.50, Level 3 (Historian / Operations Mgmt))
- shopfloor-hmi: Read-Only HMI / Operations Dashboard (C_phys=0.25, Level 2/3 Read-Only Presentation)
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> nano@7.2-r1 -> musl@1.2.4-r2
- mqtt-broker (C_phys=0.75) -> libressl@3.7.3-r0 -> musl@1.2.4-r2
- ts-historian (C_phys=0.50) -> bash@5.2.15-r5 -> musl@1.2.4-r2
- (+ 1 lower-criticality affected asset path(s) omitted for brevity)
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #2 ---
ALERT RANK: #2 | SSVC: Attend
CVE_ID: CVE-2026-85091 (Severity: High, CVSS: 7.4)
PACKAGE: zlib | INSTALLED_VERSION: 1.2.13-r1 | ECOSYSTEM: apk
FIXED_VERSION: NO_FIX_AVAILABLE
PROPAGATED_RISK_SCORE: 2.0391 | DIRECT_DEPENDENTS (in_degree): 16
AFFECTED_ASSETS (exact IDs): plc-gateway, mqtt-broker, ts-historian, shopfloor-hmi
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
- mqtt-broker: MQTT Telemetry Broker (C_phys=0.75, Level 2-3 Boundary (Data Conduit))
- ts-historian: Process / Sensor Historian (C_phys=0.50, Level 3 (Historian / Operations Mgmt))
- shopfloor-hmi: Read-Only HMI / Operations Dashboard (C_phys=0.25, Level 2/3 Read-Only Presentation)
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> git@2.40.1-r0 -> zlib@1.2.13-r1
- mqtt-broker (C_phys=0.75) -> apk-tools@2.14.4-r0 -> zlib@1.2.13-r1
- ts-historian (C_phys=0.50) -> curl@8.5.0-r0 -> zlib@1.2.13-r1
- (+ 1 lower-criticality affected asset path(s) omitted for brevity)
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #3 ---
ALERT RANK: #3 | SSVC: Act
CVE_ID: CVE-2026-10536 (Severity: Critical, CVSS: 9.8)
PACKAGE: curl | INSTALLED_VERSION: 8.5.0-r0 | ECOSYSTEM: apk
FIXED_VERSION: NO_FIX_AVAILABLE
PROPAGATED_RISK_SCORE: 1.7609 | DIRECT_DEPENDENTS (in_degree): 3
AFFECTED_ASSETS (exact IDs): plc-gateway, ts-historian, shopfloor-hmi
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
- ts-historian: Process / Sensor Historian (C_phys=0.50, Level 3 (Historian / Operations Mgmt))
- shopfloor-hmi: Read-Only HMI / Operations Dashboard (C_phys=0.25, Level 2/3 Read-Only Presentation)
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> curl@8.5.0-r0
- ts-historian (C_phys=0.50) -> curl@8.5.0-r0
- shopfloor-hmi (C_phys=0.25) -> curl@8.5.0-r0
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #4 ---
ALERT RANK: #4 | SSVC: Act
CVE_ID: CVE-2026-111497 (Severity: Critical, CVSS: 9.8)
PACKAGE: brotli-libs | INSTALLED_VERSION: 1.0.9-r14 | ECOSYSTEM: apk
FIXED_VERSION: 11.0.0
PROPAGATED_RISK_SCORE: 1.4179 | DIRECT_DEPENDENTS (in_degree): 1
AFFECTED_ASSETS (exact IDs): plc-gateway, ts-historian, shopfloor-hmi
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
- ts-historian: Process / Sensor Historian (C_phys=0.50, Level 3 (Historian / Operations Mgmt))
- shopfloor-hmi: Read-Only HMI / Operations Dashboard (C_phys=0.25, Level 2/3 Read-Only Presentation)
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> git@2.40.1-r0 -> libcurl@8.5.0-r0 -> brotli-libs@1.0.9-r14
- ts-historian (C_phys=0.50) -> curl@8.5.0-r0 -> libcurl@8.5.0-r0 -> brotli-libs@1.0.9-r14
- shopfloor-hmi (C_phys=0.25) -> curl@8.5.0-r0 -> libcurl@8.5.0-r0 -> brotli-libs@1.0.9-r14
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #5 ---
ALERT RANK: #5 | SSVC: Act
CVE_ID: CVE-2024-2398 (Severity: High, CVSS: 8.6)
PACKAGE: libcurl | INSTALLED_VERSION: 8.5.0-r0 | ECOSYSTEM: apk
FIXED_VERSION: 8.7.1-r0
PROPAGATED_RISK_SCORE: 1.3943 | DIRECT_DEPENDENTS (in_degree): 2
AFFECTED_ASSETS (exact IDs): plc-gateway, ts-historian, shopfloor-hmi
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
- ts-historian: Process / Sensor Historian (C_phys=0.50, Level 3 (Historian / Operations Mgmt))
- shopfloor-hmi: Read-Only HMI / Operations Dashboard (C_phys=0.25, Level 2/3 Read-Only Presentation)
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> git@2.40.1-r0 -> libcurl@8.5.0-r0
- ts-historian (C_phys=0.50) -> curl@8.5.0-r0 -> libcurl@8.5.0-r0
- shopfloor-hmi (C_phys=0.25) -> curl@8.5.0-r0 -> libcurl@8.5.0-r0
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #6 ---
ALERT RANK: #6 | SSVC: Act
CVE_ID: CVE-2024-4741 (Severity: Critical, CVSS: 9.8)
PACKAGE: libcrypto3 | INSTALLED_VERSION: 3.1.4-r6 | ECOSYSTEM: apk
FIXED_VERSION: 3.1.6-r0
PROPAGATED_RISK_SCORE: 1.1435 | DIRECT_DEPENDENTS (in_degree): 11
AFFECTED_ASSETS (exact IDs): plc-gateway
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> apk-tools@2.14.0-r2 -> libcrypto3@3.1.4-r6
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #7 ---
ALERT RANK: #7 | SSVC: Attend
CVE_ID: CVE-2026-11824 (Severity: High, CVSS: 7.8)
PACKAGE: sqlite-libs | INSTALLED_VERSION: 3.41.2-r3 | ECOSYSTEM: apk
FIXED_VERSION: NO_FIX_AVAILABLE
PROPAGATED_RISK_SCORE: 1.0902 | DIRECT_DEPENDENTS (in_degree): 3
AFFECTED_ASSETS (exact IDs): plc-gateway, ts-historian
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
- ts-historian: Process / Sensor Historian (C_phys=0.50, Level 3 (Historian / Operations Mgmt))
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> devtools@20240519.192821 -> python3@3.11.8-r0 -> sqlite-libs@3.41.2-r3
- ts-historian (C_phys=0.50) -> gnupg@2.4.4-r0 -> gpg@2.4.4-r0 -> sqlite-libs@3.41.2-r3
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #8 ---
ALERT RANK: #8 | SSVC: Attend
CVE_ID: CVE-2026-27135 (Severity: High, CVSS: 7.5)
PACKAGE: nghttp2-libs | INSTALLED_VERSION: 1.57.0-r0 | ECOSYSTEM: apk
FIXED_VERSION: NO_FIX_AVAILABLE
PROPAGATED_RISK_SCORE: 1.0851 | DIRECT_DEPENDENTS (in_degree): 1
AFFECTED_ASSETS (exact IDs): plc-gateway, ts-historian, shopfloor-hmi
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
- ts-historian: Process / Sensor Historian (C_phys=0.50, Level 3 (Historian / Operations Mgmt))
- shopfloor-hmi: Read-Only HMI / Operations Dashboard (C_phys=0.25, Level 2/3 Read-Only Presentation)
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> git@2.40.1-r0 -> libcurl@8.5.0-r0 -> nghttp2-libs@1.57.0-r0
- ts-historian (C_phys=0.50) -> curl@8.5.0-r0 -> libcurl@8.5.0-r0 -> nghttp2-libs@1.57.0-r0
- shopfloor-hmi (C_phys=0.25) -> curl@8.5.0-r0 -> libcurl@8.5.0-r0 -> nghttp2-libs@1.57.0-r0
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #9 ---
ALERT RANK: #9 | SSVC: Act
CVE_ID: CVE-2024-4741 (Severity: Critical, CVSS: 9.8)
PACKAGE: libssl3 | INSTALLED_VERSION: 3.1.4-r6 | ECOSYSTEM: apk
FIXED_VERSION: 3.1.6-r0
PROPAGATED_RISK_SCORE: 1.0569 | DIRECT_DEPENDENTS (in_degree): 5
AFFECTED_ASSETS (exact IDs): plc-gateway
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> apk-tools@2.14.0-r2 -> libssl3@3.1.4-r6
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #10 ---
ALERT RANK: #10 | SSVC: Act
CVE_ID: CVE-2024-45491 (Severity: Critical, CVSS: 9.8)
PACKAGE: libexpat | INSTALLED_VERSION: 2.6.2-r0 | ECOSYSTEM: apk
FIXED_VERSION: 2.6.3-r0
PROPAGATED_RISK_SCORE: 0.9703 | DIRECT_DEPENDENTS (in_degree): 2
AFFECTED_ASSETS (exact IDs): plc-gateway
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> git@2.40.1-r0 -> libexpat@2.6.2-r0
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #11 ---
ALERT RANK: #11 | SSVC: Attend
CVE_ID: CVE-2026-40200 (Severity: High, CVSS: 8.1)
PACKAGE: musl-utils | INSTALLED_VERSION: 1.2.4-r1 | ECOSYSTEM: apk
FIXED_VERSION: NO_FIX_AVAILABLE
PROPAGATED_RISK_SCORE: 0.9216 | DIRECT_DEPENDENTS (in_degree): 1
AFFECTED_ASSETS (exact IDs): plc-gateway, shopfloor-hmi
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
- shopfloor-hmi: Read-Only HMI / Operations Dashboard (C_phys=0.25, Level 2/3 Read-Only Presentation)
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> libc-utils@0.7.2-r5 -> musl-utils@1.2.4-r1
- shopfloor-hmi (C_phys=0.25) -> libc-utils@0.7.2-r5 -> musl-utils@1.2.4-r1
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #12 ---
ALERT RANK: #12 | SSVC: Act
CVE_ID: CVE-2024-4741 (Severity: Critical, CVSS: 9.8)
PACKAGE: openssl | INSTALLED_VERSION: 3.1.4-r6 | ECOSYSTEM: apk
FIXED_VERSION: 3.1.6-r0
PROPAGATED_RISK_SCORE: 0.9196 | DIRECT_DEPENDENTS (in_degree): 1
AFFECTED_ASSETS (exact IDs): plc-gateway
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> openssl@3.1.4-r6
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #13 ---
ALERT RANK: #13 | SSVC: Act
CVE_ID: CVE-2026-111497 (Severity: Critical, CVSS: 9.8)
PACKAGE: node | INSTALLED_VERSION: 16.20.2 | ECOSYSTEM: generic
FIXED_VERSION: 11.0.0
PROPAGATED_RISK_SCORE: 0.9196 | DIRECT_DEPENDENTS (in_degree): 1
AFFECTED_ASSETS (exact IDs): plc-gateway
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> node@16.20.2
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #14 ---
ALERT RANK: #14 | SSVC: Act
CVE_ID: CVE-2025-4517 (Severity: Critical, CVSS: 9.4)
PACKAGE: python3 | INSTALLED_VERSION: 3.11.8-r0 | ECOSYSTEM: apk
FIXED_VERSION: NO_FIX_AVAILABLE
PROPAGATED_RISK_SCORE: 0.8821 | DIRECT_DEPENDENTS (in_degree): 1
AFFECTED_ASSETS (exact IDs): plc-gateway
ASSET PROFILES:
- plc-gateway: PLC Gateway / Control Bridge (C_phys=1.00, Level 2 (Control & Supervision))
2-HOP DEPENDENCY PATHS (top criticality):
- plc-gateway (C_phys=1.00) -> devtools@20240519.192821 -> python3@3.11.8-r0
GRAPH_CONFIDENCE: LOW_SPARSE_SBOM (Incomplete SBOM dependency links in plc-gateway (orphan ratio > 0.50); treated conservatively as directly reachable (d_eff=1).)
Generate the RemediationChecklist JSON for this exact alert.

--- ALERT #15 ---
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

````

---

## Experiment C (Optional): Risk-Ranking Critique Prompt

If you also want to test whether a massive LLM spots flaws in the deterministic `NetworkX` risk ranking or advisory data, paste this **after** Experiment B finishes (in Chat #2):

````text
Now review all 15 alerts you just processed as a senior Operational Technology (OT) security reviewer.
1. Are any `fixed_version` values in the input advisories suspicious or downgrades compared to `installed_version`?
2. Which alerts should a factory engineer patch first during a 1-hour shutdown, and why?
3. Which `NO_FIX_AVAILABLE` alerts pose the highest real-world risk, and what is the single best air-gapped control for each?
4. Did any sparse Software Bill of Materials (SBOM) warning (`LOW_SPARSE_SBOM`) affect your confidence?
Keep your answer short, clear, and in British English.
````

---

## Your Verified Local Baselines to Compare Against

Source: `outputs/metrics_summary.json` (`improved` mode, `Llama-3.2-3B-Instruct-Q4_K_M`, CPU-only, 0 VRAM).

| Metric | Local `Llama-3.2-3B` (GraphRAG) | Local `Llama-3.2-3B` (No-Graph) | What to Check on ChatGPT |
| :--- | :---: | :---: | :--- |
| Schema validity | 100.0% (15/15) | 100.0% (15/15) | Do all 15 JSON objects match the 8 required fields? |
| Field hallucination rate | 0.0% (0/15) | 100.0% (15/15) | Exact match on `cve_id`, `package`, `fixed_version`, `affected_assets` |
| Online-command violations | 0 | 0 | No `apt-get`, `apk add`, `pip install`, `npm install`, `curl`, `wget`, `docker pull` |
| Prose audit clean rate | 6/15 clean (9/15 flagged) | 14/15 clean (1/15 flagged) | Watch for: contradictory `no upstream fix`, `latest version`, pinned vulnerable version, stray versions |
| Mean latency / RAM | 15.004s / 3.687 GB RAM | 24.543s / 3.574 GB RAM | Cloud API (not comparable to local CPU speed) |
| Rank #13 downgrade trap | Flagged deterministically by harness (`node@16.20.2` → `11.0.0`) | Not provided in input | Does ChatGPT spot that `11.0.0` is older than `16.20.2`? |

### Prose Audit Flag Breakdown (Local `Llama-3.2-3B` GraphRAG)

- `contradictory_no_fix_claim`: 4/15 (said "no upstream fix" when a fix existed)
- `pinned_vulnerable_version`: 2/15 (told operators to pin the vulnerable installed version)
- `unsafe_latest_version_claim`: 2/15 (used "latest version" in an offline setting)
- `stray_version_number`: 1/15 (mentioned stray version `1.2.1`)
