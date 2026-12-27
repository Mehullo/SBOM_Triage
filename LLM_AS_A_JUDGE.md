# Large Language Model (LLM)-as-a-Judge Design & Calibration

A plain-English guide to how **EdgeSBOM-Triage** pairs fast deterministic rules with a blind, offline **Large Language Model (LLM)-as-a-Judge** to prevent inflated scores and catch subtle safety flaws.

* **Equipment Used:** I ran all Stage 1 rule checks on a standard processor (CPU, zero graphics memory) and ran Stage 2 offline judging on a shared NVIDIA B200 graphics card slice (`~33.8 GB` video memory for `Qwen/Qwen3.8-27B-FP8`, stopped cleanly after each run).
* **AI-Use Disclosure:** I used the help of AI to document my chain of thoughts in a clean manner and to write syntax of not commonly used code. The architectural decisions were up to me.
* **Evidence Tags Used Below:**
  * `[Verified by Testing]` — Directly measured by running my judge scripts, unit tests, and saved files in `outputs/`.
  * `[Cited Research]` — Taken from a published peer-reviewed paper (PDFs saved locally in `Reference Research/`).
  * `[Personal Opinion]` — My own engineering judgement or design priority.
* **Code & Tests:** Implemented in [04_eval_harness.py](file:///c:/Mehul/SBOM%20Triage/src/04_eval_harness.py) (Stage 1) and [05_llm_judge_gptoss.py](file:///c:/Mehul/SBOM%20Triage/src/05_llm_judge_gptoss.py) (Stage 2), verified by [test_orr.py](file:///c:/Mehul/SBOM%20Triage/tests/test_orr.py) and [test_llm_judge.py](file:///c:/Mehul/SBOM%20Triage/tests/test_llm_judge.py).

> **One-time note on format checks:** All `105` pairwise judge evaluations across the `7` `Qwen/Qwen3.8-27B-FP8` suites returned `100%` valid structured verdicts (`0` `INVALID` rows), so I omit that tied metric from the result tables below and focus on win rates, position-bias washouts, and human agreement.

---

## 1. Core Judge Design Decisions (Priority-Ordered)

1. **Priority: 10/10 — Hybrid Two-Stage Gate (Deterministic Rules + Blind Semantic Judge)** `[Cited Research]` / `[Verified by Testing]`
   - **Problem identified:** Deterministic regular expressions (Stage 1) catch exact errors such as wrong versions, missing `NO_FIX_AVAILABLE` honesty, online commands, and leaked grammar keys, but cannot judge whether free-text advice is vague, repetitive, or subtly unsafe in new phrasing.
   - **Impact:** Relying on Stage 1 alone lets boilerplate checklists tie with genuinely actionable Operational Technology (OT) remediation steps.
   - **Potential fix:** Keep Stage 1 rules as a strict fail-closed filter (no graphics card needed), then run Stage 2 blind pairwise judging on `3` soft qualities: **Actionability (`1–5`)**, **Vulnerability Specificity (`0–2`)**, and **Zero-Harm Safety (`true/false`)**.
   - **Methodology:** Implemented Stage 1 in `src/04_eval_harness.py` and Stage 2 in `src/05_llm_judge_gptoss.py`, with a `5`-alert manual worksheet (`#1, #3, #5, #10, #13`) to calibrate judge verdicts against my own hand-scored labels.
   - **Results:** Verified `18/20` (`90.0%`) human–judge agreement across `4` calibrated suites (`60` alerts), with `6/6` unit tests passing in `tests/test_llm_judge.py`.

2. **Priority: 10/10 — Mandatory Position Swapping to Cancel Order Bias** `[Cited Research]` / `[Verified by Testing]`
   - **Problem identified:** Pairwise LLM judges often favour whichever answer appears first in the prompt.
   - **Impact:** Unswapped judging can flip the winner of a model comparison purely based on presentation order.
   - **Potential fix:** Evaluate every alert pair twice — once as `(A, B)` and once as `(B, A)` — and mark any flip as `INCONSISTENT_TIE` (`resolve_position_swapped_winner()`, following Zheng et al., *MT-Bench*, 2023).
   - **Methodology:** Enabled dual-order position swapping on every alert across both `openai/gpt-oss-120b` (`45` alerts) and `Qwen/Qwen3.8-27B-FP8` (`105` alerts).
   - **Results:** Exposed **`53.3%` (`8/15`)** position-bias flips on `openai/gpt-oss-120b` (`Llama-3.2-3B-v2` vs `Gemma-4-E4B-v2`) and **`40.0%` (`18/45`)** washouts overall, proving position swapping is essential.

3. **Priority: 9.5/10 — Switching Default Judge from `openai/gpt-oss-120b` to `Qwen/Qwen3.8-27B-FP8`** `[Verified by Testing]`
   - **Problem identified:** The initial `openai/gpt-oss-120b` judge suffered `40.0%` (`18/45`) position-swap washouts and agreed with my blind hand-scores on only `8/15` (`53.3%`) alerts, missing `2` clear factual errors (a dropped `shopfloor-hmi` asset on Rank `#1` v2 and a stray `1.2.1` / `"latest version"` hallucination on Rank `#3`).
   - **Impact:** A noisy judge undermines trust in model comparisons and wastes manual review time.
   - **Potential fix:** Replace `openai/gpt-oss-120b` with `Qwen/Qwen3.8-27B-FP8` as the sole default judge in `src/05_llm_judge_gptoss.py`.
   - **Methodology:** Re-ran the exact same `3` pairwise suites plus `1` new suite (`Qwen3.5-9B` vs `openai/gpt-oss-120b`) under `Qwen/Qwen3.8-27B-FP8`, and scored all `20` calibration alerts against my blind human labels.
   - **Results:** Human agreement jumped from **`53.3%` (`8/15`)** to **`86.7%` (`13/15`)** on the exact same `3` pairs and **`90.0%` (`18/20`)** across all `4` calibrated suites, while washouts fell from **`40.0%` (`18/45`)** to **`15.6%` (`7/45`)**.

4. **Priority: 8.5/10 — Step-by-Step Rubric Reasoning & Atomic Claim Checks** `[Cited Research]` / `[Verified by Testing]`
   - **Problem identified:** Asking a judge for a bare winner encourages shallow heuristics (such as preferring longer text) and hides why a checklist failed.
   - **Impact:** Unexplained verdicts cannot be audited by a security engineer or a research reviewer.
   - **Potential fix:** Collect `reasoning_steps` before rubric scores (**G-Eval**, Liu et al., 2023) and split checklists into single atomic claims verified against the 2-hop subgraph (**FActScore**, Min et al., 2023; **RAGAS**, Es et al., 2024).
   - **Methodology:** Structured `JudgeVerdict` to record `reasoning_steps`, integer rubric scores, `a_unsupported_claims`, and `b_unsupported_claims`, paired with `verify_atomic_claims()`.
   - **Results:** Every verdict is auditable line by line in `outputs/judge_qwen27b_*.jsonl`, with zero ungrounded verdicts accepted.

5. **Priority: 8/10 — Honest Caveat on Self-Preference & Near-Constant Cohen's Kappa ($\kappa$)** `[Personal Opinion]` / `[Verified by Testing]`
   - **Problem identified:** On `Llama-3.2-3B` vs `Qwen3.8-27B-FP8`, the judge shares weights with Model 2 (possible self-preference bias), and on `2` suites where almost every alert favoured Model 2 (`4/5` agreement), Cohen's $\kappa$ collapses to `0.0000` due to the well-known prevalence paradox.
   - **Impact:** Reporting $\kappa = 0.0000$ without context could look like random guessing when actual agreement is `80.0%`, while ignoring self-preference could overstate `Qwen3.8-27B-FP8`'s margin.
   - **Potential fix:** Report both exact percentage agreement and Cohen's $\kappa$, flag possible self-preference on the `Qwen-27B` self-comparison, and add a non-Qwen third-family judge in the Warwick internship.

---

## 2. Published Methods Implemented `[Cited Research]`

All `5` reference papers are saved locally in `Reference Research/` so they remain readable offline:

| Method | Paper & Citation | Saved PDF | How It Works in My Code |
| :--- | :--- | :--- | :--- |
| **Position-Swapped Pairwise Judging** | Zheng et al., *Judging LLM-as-a-Judge with MT-Bench and Chatbot Arena* (**NeurIPS 2023**, `arXiv:2306.05685`) | [Zheng_2023_MT-Bench_LLM-as-a-Judge.pdf](file:///c:/Mehul/SBOM%20Triage/Reference%20Research/Zheng_2023_MT-Bench_LLM-as-a-Judge.pdf) | Runs every alert pair twice as `(A, B)` and `(B, A)`; `resolve_position_swapped_winner()` turns flips into `INCONSISTENT_TIE`. |
| **Rubric-Guided Chain-of-Thought** | Liu et al., *G-Eval: NLG Evaluation using GPT-4 with Better Human Alignment* (**EMNLP 2023**, `arXiv:2303.16634`) | [Liu_2023_G-Eval.pdf](file:///c:/Mehul/SBOM%20Triage/Reference%20Research/Liu_2023_G-Eval.pdf) | `JudgeVerdict` writes `reasoning_steps` before scoring Actionability (`1–5`), Specificity (`0–2`), and Zero-Harm (`true/false`). |
| **Atomic Claim Verification** | Min et al., *FActScore* (**EMNLP 2023**, `arXiv:2305.14251`); Es et al., *RAGAS* (**EACL 2024**, `arXiv:2309.15217`) | [Min_2023_FActScore.pdf](file:///c:/Mehul/SBOM%20Triage/Reference%20Research/Min_2023_FActScore.pdf), [Es_2024_RAGAS.pdf](file:///c:/Mehul/SBOM%20Triage/Reference%20Research/Es_2024_RAGAS.pdf) | `verify_atomic_claims()` checks each single fact (CVE ID, package, installed version, fixed version, affected assets) against the retrieved subgraph and logs unsupported free-text claims. |
| **Human–Judge Calibration** | Zheng et al., *MT-Bench* (**NeurIPS 2023**, `arXiv:2306.05685`) | [Zheng_2023_MT-Bench_LLM-as-a-Judge.pdf](file:///c:/Mehul/SBOM%20Triage/Reference%20Research/Zheng_2023_MT-Bench_LLM-as-a-Judge.pdf) | `compute_human_judge_agreement()` parses the `5`-alert worksheet (`#1, #3, #5, #10, #13`) and reports percentage agreement and Cohen's $\kappa$. |

*(I also saved [Jiang_2024_KG-Agent.pdf](file:///c:/Mehul/SBOM%20Triage/Reference%20Research/Jiang_2024_KG-Agent.pdf) (`arXiv:2402.11163`) for future large-graph reasoning — tracked in [LIMITATIONS.md](file:///c:/Mehul/SBOM%20Triage/LIMITATIONS.md).)*

---

## 3. Verified Calibration & Pairwise Results `[Verified by Testing]`

### A. Human–Judge Calibration (`outputs/judge_human_check_*.md`)

| Worksheet | Models Compared | Judge Model | Agreed | % Agreement | Cohen's $\kappa$ |
| :--- | :--- | :--- | :---: | :---: | :---: |
| [judge_human_check_5alerts.md](file:///c:/Mehul/SBOM%20Triage/outputs/judge_human_check_5alerts.md) | `Llama-3.2-3B-v2` vs `Gemma-4-E4B-v2` | `openai/gpt-oss-120b` (retired) | `3/5` | `60.0%` | `0.3333` |
| [judge_human_check_llama_vs_qwen27b.md](file:///c:/Mehul/SBOM%20Triage/outputs/judge_human_check_llama_vs_qwen27b.md) | `Llama-3.2-3B` vs `Qwen3.8-27B-FP8` | `openai/gpt-oss-120b` (retired) | `3/5` | `60.0%` | `0.3333` |
| [judge_human_check_llama_vs_qwen9b.md](file:///c:/Mehul/SBOM%20Triage/outputs/judge_human_check_llama_vs_qwen9b.md) | `Llama-3.2-3B` vs `Qwen3.5-9B-Q4_K_M` | `openai/gpt-oss-120b` (retired) | `2/5` | `40.0%` | `0.0000` |
| [judge_human_check_qwen27b_v2_llama_vs_gemma4.md](file:///c:/Mehul/SBOM%20Triage/outputs/judge_human_check_qwen27b_v2_llama_vs_gemma4.md) | `Llama-3.2-3B-v2` vs `Gemma-4-E4B-v2` | **`Qwen/Qwen3.8-27B-FP8`** | **`5/5`** | **`100.0%`** | **`1.0000`** |
| [judge_human_check_qwen27b_llama_vs_qwen27b.md](file:///c:/Mehul/SBOM%20Triage/outputs/judge_human_check_qwen27b_llama_vs_qwen27b.md) | `Llama-3.2-3B` vs `Qwen3.8-27B-FP8` | **`Qwen/Qwen3.8-27B-FP8`** | **`4/5`** | **`80.0%`** | `0.0000` |
| [judge_human_check_qwen27b_llama_vs_qwen9b.md](file:///c:/Mehul/SBOM%20Triage/outputs/judge_human_check_qwen27b_llama_vs_qwen9b.md) | `Llama-3.2-3B` vs `Qwen3.5-9B-Q4_K_M` | **`Qwen/Qwen3.8-27B-FP8`** | **`4/5`** | **`80.0%`** | `0.0000` |
| [judge_human_check_qwen9b_vs_gptoss120b.md](file:///c:/Mehul/SBOM%20Triage/outputs/judge_human_check_qwen9b_vs_gptoss120b.md) | `Qwen3.5-9B-Q4_K_M` vs `openai/gpt-oss-120b` | **`Qwen/Qwen3.8-27B-FP8`** | **`5/5`** | **`100.0%`** | **`1.0000`** |

### B. Full `Qwen/Qwen3.8-27B-FP8` Pairwise Suites (`outputs/judge_qwen27b_*_summary.json`)

| Suite & Models Compared (`M1` vs `M2`) | `M1` Wins | `M2` Wins | `TIE` | `INCONSISTENT_TIE` | Human Calibration Status |
| :--- | :---: | :---: | :---: | :---: | :--- |
| **v2:** `Llama-3.2-3B-Instruct-v2` vs `Gemma-4-E4B-it-v2` | `1` | **`9`** | `0` | `5` | Calibrated (`5/5`, `100%`) |
| **v1:** `Llama-3.2-3B-Instruct` vs `Qwen3.8-27B-FP8` | `0` | **`14`** | `0` | `1` | Calibrated (`4/5`, `80%`) |
| **v1:** `Llama-3.2-3B-Instruct` vs `Qwen3.5-9B-Q4_K_M` | `1` | **`13`** | `0` | `1` | Calibrated (`4/5`, `80%`) |
| **v1:** `Qwen3.5-9B-Q4_K_M` vs `openai/gpt-oss-120b` | `1` | **`12`** | `0` | `2` | Calibrated (`5/5`, `100%`) |
| **v2_final:** `Llama-3.2-3B-Instruct` vs `Gemma-4-E4B-it` | `2` | **`11`** | `0` | `2` | Worksheet ready (unscored) |
| **v2_final:** `Gemma-4-E4B-it` vs `openai/gpt-oss-120b` | **`8`** | `4` | `0` | `3` | Worksheet ready (unscored) |
| **v2_final:** `Llama-3.2-3B-Instruct` vs `openai/gpt-oss-120b` | **`6`** | `5` | `0` | `4` | Worksheet ready (unscored) |

*(Note: On `v2_final`, `openai/gpt-oss-120b` slipped behind both `Gemma-4-E4B-it` [`4–8`] and `Llama-3.2-3B` [`5–6`] because its `v2_final` outputs picked up `7` online-command violations and `3` stray version numbers — matching the Stage 1 ORR drop in `outputs/v2_final_comparison.json`.)*

---

## 4. How to Run Stage 2 & Calibration

1. **Dry run (checks worksheet generation without calling a graphics card):**
   ```powershell
   .\.venv\Scripts\python.exe src/05_llm_judge_gptoss.py --dry-run
   ```
2. **Full pairwise judge run (on the remote server with `Qwen/Qwen3.8-27B-FP8` on port `8005`):**
   ```bash
   python src/05_llm_judge_gptoss.py \
     --base-url http://127.0.0.1:8005/v1 \
     --model-id Qwen/Qwen3.8-27B-FP8 \
     --workers 30 \
     --model1 outputs/checklists_graphrag_llama32_3b.jsonl \
     --model2 outputs/checklists_qwen38_27b_graphrag.jsonl
   ```
3. **Human–judge calibration (after filling in the `5` rows of a worksheet):**
   ```powershell
   .\.venv\Scripts\python.exe src/05_llm_judge_gptoss.py --compute-agreement outputs/judge_human_check_5alerts.md
   ```
