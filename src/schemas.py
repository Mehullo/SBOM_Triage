"""Pydantic v2 schemas for EdgeSBOM-Triage (Strengths-First Vertical Slice).

Defines the strict `RemediationChecklist` output schema fed into
`llama-cpp-python` JSON grammar enforcement, plus typed records for 2-hop
Graph-Retrieval-Augmented Generation (GraphRAG) subgraph context and
deterministic hallucination verification.
"""

from __future__ import annotations

from typing import List, Literal, Optional
from pydantic import BaseModel, Field


class RemediationChecklist(BaseModel):
    """Strict flat output schema enforced via llama-cpp-python GBNF grammar."""

    cve_id: str = Field(
        ...,
        description="Exact Common Vulnerabilities and Exposures (CVE) or advisory ID from the input subgraph.",
    )
    package: str = Field(
        ...,
        description="Exact vulnerable software package name from the input subgraph.",
    )
    installed_version: str = Field(
        ...,
        description="Exact currently installed package version observed in the Software Bill of Materials (SBOM).",
    )
    fixed_version: str = Field(
        ...,
        description="Exact patched version from Grype ground truth, or 'NO_FIX_AVAILABLE' if unpatched.",
    )
    affected_assets: List[str] = Field(
        ...,
        min_length=1,
        max_length=5,
        description="Exact list of impacted shop-floor edge asset_ids reachable from this package.",
    )
    operational_impact: str = Field(
        ...,
        description="Short 2-3 sentence plain-English summary for a factory engineer explaining physical shop-floor risk.",
    )
    offline_upgrade_steps: List[str] = Field(
        ...,
        min_length=1,
        max_length=4,
        description="2-4 concise air-gapped repair steps (offline staging rebuild, signed artefact transfer, verification).",
    )
    airgapped_mitigation: List[str] = Field(
        ...,
        min_length=1,
        max_length=4,
        description="2-4 concise Operational Technology (OT) compensating controls (VLAN isolation, firewall rules, monitoring).",
    )


class SubgraphContext(BaseModel):
    """Compact 2-hop NetworkX ego-graph context (<500 tokens) for GraphRAG."""

    rank: int
    cve_id: str
    package: str
    purl: str
    installed_version: str
    fixed_version: str
    cvss_score: float
    propagated_risk_score: float
    in_degree: int
    affected_assets: List[str]
    max_physical_criticality: float
    dependency_paths: List[str] = Field(
        default_factory=list,
        description="Top shortest dependency paths from affected edge Asset nodes to this package.",
    )


class GroundingAuditResult(BaseModel):
    """Deterministic rule-based hallucination check for a generated checklist."""

    cve_id_expected: str
    mode: Literal["graphrag", "no_graph"]
    schema_valid: bool
    entity_grounded: bool
    fixed_version_grounded: bool
    assets_grounded: bool
    exact_match_grounded: bool
    errors: List[str] = Field(default_factory=list)
    ttft_seconds: Optional[float] = None
    total_latency_seconds: Optional[float] = None
    tokens_per_second: Optional[float] = None
    peak_rss_gb: Optional[float] = None
