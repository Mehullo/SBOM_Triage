"""Pydantic v2 schemas for EdgeSBOM-Triage.

Provides strict JSON-schema enforcement for air-gapped llama.cpp SLM checklist
generation (`RemediationChecklist`) as well as typed contracts for GraphRAG
2-hop subgraph serialization and deterministic hallucination auditing.
"""

from __future__ import annotations

from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class RemediationChecklist(BaseModel):
    """Strict output schema enforced via llama-cpp-python JSON grammar."""

    cve_id: str = Field(
        ...,
        description="Exact CVE or OSV vulnerability identifier from the input subgraph (e.g. CVE-2023-38545).",
    )
    package: str = Field(
        ...,
        description="Exact vulnerable software package name from the input subgraph.",
    )
    installed_version: str = Field(
        ...,
        description="Exact currently installed package version observed in the SBOM.",
    )
    target_fixed_version: str = Field(
        ...,
        description="Exact patched version from the offline OSV database, or 'NO_FIX_AVAILABLE' if unpatched.",
    )
    affected_edge_assets: List[str] = Field(
        ...,
        min_length=1,
        description="Exact list of impacted shop-floor edge asset_ids reachable in the dependency graph.",
    )
    priority_tier: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = Field(
        ...,
        description="Operational triage priority reflecting cyber-physical propagated risk.",
    )
    plain_english_risk: str = Field(
        ...,
        description="Concise 2-3 sentence explanation for a shop-floor OT engineer describing physical impact.",
    )
    offline_upgrade_steps: List[str] = Field(
        ...,
        min_length=1,
        description="Step-by-step air-gapped remediation commands or maintenance window actions.",
    )
    airgapped_compensating_controls: List[str] = Field(
        ...,
        min_length=1,
        description="Immediate OT mitigations (VLAN isolation, firewall rules, read-only mode) if patching must wait for a maintenance window.",
    )


class SubgraphContext(BaseModel):
    """Deterministic 2-hop ego-graph payload serialized into the SLM prompt."""

    rank: int
    cve_id: str
    package: str
    purl: str
    installed_version: str
    fixed_version: str
    cvss_score: float
    epss_score: float
    is_kev: bool
    base_exploitability_score: float
    propagated_risk_score: float
    in_degree: int
    affected_edge_assets: List[str]
    max_physical_criticality: float
    dependency_chains: List[str] = Field(
        default_factory=list,
        description="Shortest paths from shop-floor assets to the vulnerable package.",
    )


class HallucinationAuditResult(BaseModel):
    """Deterministic rule-based verification result for a generated checklist."""

    cve_id_expected: str
    model_name: str
    mode: Literal["graphrag", "no_graph"]
    schema_valid: bool
    entity_grounded: bool
    version_grounded: bool
    asset_grounded: bool
    exact_match_grounded: bool
    errors: List[str] = Field(default_factory=list)
    ttft_seconds: Optional[float] = None
    total_latency_seconds: Optional[float] = None
    tokens_per_second: Optional[float] = None
