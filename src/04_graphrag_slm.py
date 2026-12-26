"""Step 4 (Air-Gapped Triage Phase — ZERO NETWORK CALLS): Quantised SLM + GraphRAG.

Serializes deterministic 2-hop NetworkX ego-graphs (<1,200 tokens) for Top-15
prioritized vulnerabilities and runs local `llama-cpp-python` (Q4_K_M GGUF)
with strict Pydantic v2 JSON grammar enforcement (`RemediationChecklist`).

Supports both DGX GPU (`n_gpu_layers=-1`) and simulated SME CPU-only workstation
(`n_gpu_layers=0, n_threads=8`) execution with deterministic `temperature=0.0, seed=42`
and JSONL checkpointing.

Status: Scaffolded (to be implemented in Step 4, Hours 7–11).
"""

from __future__ import annotations


def main() -> int:
    raise NotImplementedError("Step 4 (`04_graphrag_slm.py`) will be implemented after Step 3 graph risk scoring.")


if __name__ == "__main__":
    raise SystemExit(main())
