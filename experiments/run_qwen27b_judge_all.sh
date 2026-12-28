#!/usr/bin/env bash
set -euo pipefail

# Launches Qwen/Qwen3.8-27B-FP8 once on port 8005 (offline, CUDA graphs,
# --max-num-seqs 32, --gpu-memory-utilization 0.85, --enable-prefix-caching,
# --language-model-only, enable_thinking=False) and re-runs the three remaining
# pairwise position-swapped LLM-as-a-judge suites (--workers 30).
# Stops only my own PID on exit.

PORT=8005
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
    echo "[CLEANUP] Stopping ONLY our Qwen3.8-27B-FP8 judge PID=${VLLM_PID} ..."
    kill -TERM "${VLLM_PID}" 2>/dev/null || true
    sleep 3
    if kill -0 "${VLLM_PID}" 2>/dev/null; then
      kill -KILL "${VLLM_PID}" 2>/dev/null || true
    fi
    echo "[CLEANUP] Our Qwen3.8-27B-FP8 PID=${VLLM_PID} stopped."
  fi
  echo "=== POST-RUN NVIDIA-SMI ==="
  nvidia-smi | grep -E 'MiB /|python' || true
}
trap cleanup_our_vllm EXIT

nohup "${PARENT_DIR}/.venv/bin/vllm" serve Qwen/Qwen3.8-27B-FP8 \
  --host 127.0.0.1 \
  --port "${PORT}" \
  --max-model-len 4096 \
  --max-num-seqs 32 \
  --gpu-memory-utilization 0.85 \
  --language-model-only \
  --enable-prefix-caching \
  --default-chat-template-kwargs '{"enable_thinking": false}' \
  > logs/vllm_qwen27b_judge_all.log 2>&1 < /dev/null &

VLLM_PID=$!
echo "${VLLM_PID}" > logs/vllm_qwen27b_judge_all.pid
echo "[INFO] Launched Qwen3.8-27B-FP8 judge PID=${VLLM_PID} on port ${PORT}"

READY=0
for i in $(seq 1 120); do
  if ! kill -0 "${VLLM_PID}" 2>/dev/null; then
    echo "[ERROR] Our vLLM PID=${VLLM_PID} exited early!"
    tail -n 35 logs/vllm_qwen27b_judge_all.log
    exit 1
  fi
  if curl -s -m 2 "http://127.0.0.1:${PORT}/v1/models" | grep -q 'Qwen3.8-27B-FP8'; then
    echo "[READY] Qwen3.8-27B-FP8 judge healthy on port ${PORT} after $((i*3))s!"
    READY=1
    break
  fi
  sleep 3
done
if [ "${READY}" -ne 1 ]; then
  echo "[TIMEOUT] Qwen3.8-27B-FP8 judge did not become ready within 360s"
  tail -n 30 logs/vllm_qwen27b_judge_all.log
  exit 1
fi

echo "=== SUITE 1/3: Llama-3.2-3B-Instruct-v2 vs Gemma-4-E4B-it-v2 ==="
python src/05_llm_judge_gptoss.py \
  --base-url "http://127.0.0.1:${PORT}/v1" \
  --model-id "Qwen/Qwen3.8-27B-FP8" \
  --workers 30 \
  --model1 outputs/checklists_graphrag_llama32_3b_v2.jsonl \
  --model1-label "Llama-3.2-3B-Instruct-v2" \
  --model2 outputs/checklists_graphrag_gemma4_v2.jsonl \
  --model2-label "Gemma-4-E4B-it-v2" \
  --output outputs/judge_qwen27b_v2_llama_vs_gemma4.jsonl \
  --summary-output outputs/judge_qwen27b_v2_llama_vs_gemma4_summary.json \
  --human-sheet outputs/judge_human_check_qwen27b_v2_llama_vs_gemma4.md \
  --limit 15

echo "=== SUITE 2/3: Llama-3.2-3B-Instruct vs Qwen3.8-27B-FP8 ==="
python src/05_llm_judge_gptoss.py \
  --base-url "http://127.0.0.1:${PORT}/v1" \
  --model-id "Qwen/Qwen3.8-27B-FP8" \
  --workers 30 \
  --model1 outputs/checklists_graphrag_llama32_3b.jsonl \
  --model1-label "Llama-3.2-3B-Instruct" \
  --model2 outputs/checklists_qwen38_27b_graphrag.jsonl \
  --model2-label "Qwen3.8-27B-FP8" \
  --output outputs/judge_qwen27b_llama_vs_qwen27b.jsonl \
  --summary-output outputs/judge_qwen27b_llama_vs_qwen27b_summary.json \
  --human-sheet outputs/judge_human_check_qwen27b_llama_vs_qwen27b.md \
  --limit 15

echo "=== SUITE 3/3: Llama-3.2-3B-Instruct vs Qwen3.5-9B-Q4_K_M ==="
python src/05_llm_judge_gptoss.py \
  --base-url "http://127.0.0.1:${PORT}/v1" \
  --model-id "Qwen/Qwen3.8-27B-FP8" \
  --workers 30 \
  --model1 outputs/checklists_graphrag_llama32_3b.jsonl \
  --model1-label "Llama-3.2-3B-Instruct" \
  --model2 outputs/checklists_qwen35_9b_graphrag.jsonl \
  --model2-label "Qwen3.5-9B-Q4_K_M" \
  --output outputs/judge_qwen27b_llama_vs_qwen9b.jsonl \
  --summary-output outputs/judge_qwen27b_llama_vs_qwen9b_summary.json \
  --human-sheet outputs/judge_human_check_qwen27b_llama_vs_qwen9b.md \
  --limit 15

echo "[ALL DONE] All 3 Qwen3.8-27B-FP8 judge suites finished cleanly!"
