#!/usr/bin/env bash
set -euo pipefail

# Clean gpt-oss-120b runner (FlashInfer kernels are now cached -> fast boot):
#   Step A: Top-15 GraphRAG (max_tokens=2048, concurrent=8)
#   Step B: LLM-as-a-judge (NO self-judging) Llama-3.2-3B vs Qwen3.8-27B-FP8
#   Step C: LLM-as-a-judge (NO self-judging) Llama-3.2-3B vs Qwen3.5-9B-Q4_K_M
# Stops only my own PID on exit — never touches any other GPU process.

PORT=8004
mkdir -p logs .cache/vllm .cache/xdg outputs
PARENT_DIR="$(cd .. && pwd)"
SBOM_DIR="$(pwd)"
export HF_HOME="${PARENT_DIR}/.cache/huggingface"
export VLLM_CACHE_ROOT="${SBOM_DIR}/.cache/vllm"
export XDG_CACHE_HOME="${SBOM_DIR}/.cache/xdg"
export HF_HUB_OFFLINE=1

VLLM_PID=""
cleanup_our_vllm() {
  if [ -n "${VLLM_PID}" ] && [[ "${VLLM_PID}" =~ ^[0-9]+$ ]]; then
    echo "[CLEANUP] Stopping ONLY our gpt-oss-120b PID=${VLLM_PID} ..."
    kill -TERM "${VLLM_PID}" 2>/dev/null || true
    sleep 3
    if kill -0 "${VLLM_PID}" 2>/dev/null; then
      kill -KILL "${VLLM_PID}" 2>/dev/null || true
    fi
    echo "[CLEANUP] Our gpt-oss-120b PID=${VLLM_PID} stopped."
  fi
  echo "=== POST-RUN NVIDIA-SMI ==="
  nvidia-smi | grep -E 'MiB /|python' || true
}
trap cleanup_our_vllm EXIT

nohup "${PARENT_DIR}/.venv/bin/vllm" serve openai/gpt-oss-120b \
  --host 127.0.0.1 \
  --port "${PORT}" \
  --max-model-len 4096 \
  --max-num-seqs 8 \
  --gpu-memory-utilization 0.78 \
  --enforce-eager \
  --enable-prefix-caching \
  > logs/vllm_gptoss120b_clean.log 2>&1 < /dev/null &

VLLM_PID=$!
echo "${VLLM_PID}" > logs/vllm_gptoss_clean.pid
echo "[INFO] Launched our gpt-oss-120b PID=${VLLM_PID} on port ${PORT}"

READY=0
for i in $(seq 1 120); do
  if ! kill -0 "${VLLM_PID}" 2>/dev/null; then
    echo "[ERROR] Our vLLM PID=${VLLM_PID} exited early!"
    tail -n 35 logs/vllm_gptoss120b_clean.log
    exit 1
  fi
  if curl -s -m 2 "http://127.0.0.1:${PORT}/v1/models" | grep -q 'gpt-oss-120b'; then
    echo "[READY] gpt-oss-120b healthy on port ${PORT} after $((i*3))s!"
    READY=1
    break
  fi
  sleep 3
done
if [ "${READY}" -ne 1 ]; then
  echo "[TIMEOUT] Did not become ready within 360s"
  tail -n 30 logs/vllm_gptoss120b_clean.log
  exit 1
fi

echo "=== STEP A: gpt-oss-120b TOP-15 GRAPHRAG (max_tokens=2048, concurrent=8) ==="
python experiments/rerun_gptoss_v2.py

echo "=== STEP B: JUDGE (max_tokens=2048) — Llama-3.2-3B vs Qwen3.8-27B-FP8 ==="
python src/05_llm_judge_gptoss.py \
  --base-url "http://127.0.0.1:${PORT}/v1" \
  --model1 outputs/checklists_graphrag_llama32_3b.jsonl \
  --model1-label "Llama-3.2-3B-Instruct" \
  --model2 outputs/checklists_qwen38_27b_graphrag.jsonl \
  --model2-label "Qwen3.8-27B-FP8" \
  --output outputs/judge_gptoss120b_llama_vs_qwen27b.jsonl \
  --summary-output outputs/judge_gptoss120b_llama_vs_qwen27b_summary.json \
  --human-sheet outputs/judge_human_check_llama_vs_qwen27b.md \
  --limit 15

echo "=== STEP C: JUDGE (max_tokens=2048) — Llama-3.2-3B vs Qwen3.5-9B-Q4_K_M ==="
python src/05_llm_judge_gptoss.py \
  --base-url "http://127.0.0.1:${PORT}/v1" \
  --model1 outputs/checklists_graphrag_llama32_3b.jsonl \
  --model1-label "Llama-3.2-3B-Instruct" \
  --model2 outputs/checklists_qwen35_9b_graphrag.jsonl \
  --model2-label "Qwen3.5-9B-Q4_K_M" \
  --output outputs/judge_gptoss120b_llama_vs_qwen9b.jsonl \
  --summary-output outputs/judge_gptoss120b_llama_vs_qwen9b_summary.json \
  --human-sheet outputs/judge_human_check_llama_vs_qwen9b.md \
  --limit 15

echo "[ALL DONE] gpt-oss-120b Steps A, B, C completed cleanly!"
