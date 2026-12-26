# Limitations & v2.0 Expansion Roadmap

To maintain strict scientific honesty for the University of Warwick research internship evaluation, all **v1.0** scope boundaries are explicitly documented below alongside the planned **v2.0** post-deadline upgrades.

---

## v1.0 Scope Boundaries (48-Hour Sprint Baseline)

1. **Corpus Scale (8 Containers):** v1.0 evaluates 8 representative industrial edge containers (`node-red`, `mosquitto`, `ultralytics`, `ros2`, `influxdb`, `onnxruntime`, `alpine`, `grafana`). While diverse across OT protocols, robotics, CV inference, and embedded Linux, it does not yet cover full factory-wide Kubernetes/K3s clusters or proprietary PLC firmware binaries.
2. **Static Dependency Reachability:** Transitive dependency paths (`DEPENDS_ON`) are parsed from CycloneDX SBOM metadata. Static package presence does not guarantee runtime call-graph reachability (i.e., a vulnerable function inside a library may never be invoked by the container's entrypoint).
3. **Expert-Defined Criticality Weights ($C_{\text{phys}}$):** Shop-floor physical criticality scores (`0.40`–`1.00`) and propagation hyperparameters ($\gamma = 0.85, \alpha = 0.15$) are domain-informed deterministic priors rather than empirically calibrated failure-cost parameters from a specific manufacturing plant.
4. **Simulated Historical Compromise Injection:** Because real industrial OT breach datasets with complete SBOMs are confidential, Objective 4 accuracy metrics (Precision@10, Recall@10, NDCG@10) are benchmarked by injecting 6 well-documented historical supply-chain CVEs into both high- and low-criticality edge containers.
5. **Quantised SLM Pair (2 Models, Q4_K_M Only):** v1.0 benchmarks `Qwen2.5-7B-Instruct-Q4_K_M` and `Llama-3.2-3B-Instruct-Q4_K_M` on both DGX GPU and simulated SME CPU-only (`n_gpu_layers=0, n_threads=8`) execution, without multi-bit quantisation ablations.
6. **Pinned Image Tags:** `mcr.microsoft.com/onnxruntime/server:latest` uses a floating tag in the reference guide; its exact image digest will be recorded from the generated CycloneDX SBOM metadata for reproducibility.

---

## Planned v2.0 Upgrades (Pre-New Year Review)

* **20-Container Industrial Corpus:** Expand to 20 edge images (adding OPC-UA servers, OpenPLC, K3s edge nodes, and embedded Debian/Ubuntu base images).
* **3-Model & Quantisation Ablation:** Add `Phi-3.5-mini-instruct` and compare `Q4_K_M` vs. `Q8_0` across schema validity, grounding accuracy, and CPU-only latency.
* **Hyperparameter Sensitivity Analysis:** Sweep hop-decay $\gamma \in \{0.60, 0.75, 0.85, 0.95\}$, centrality multiplier $\alpha$, and perturbed $C_{\text{phys}}$ weights to test ranking stability (Kendall's $\tau$ / Spearman's $\rho$).
* **VEX / Reachability Filtering:** Integrate CycloneDX Vulnerability Exploitability eXchange (VEX) annotations to suppress non-reachable library alerts.
