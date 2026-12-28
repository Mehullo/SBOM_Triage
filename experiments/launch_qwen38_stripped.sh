#!/usr/bin/env bash
set -euo pipefail

# Runs strictly inside Mehul/EdgeSBOM-Triage/ on free port 8003.
# Records only my own PID in logs/vllm_edgesbom.pid — never touches other jobs.
mkdir -p logs .cache/vllm .cache/xdg

python -c "import socket; s=socket.socket(); s.bind(('127.0.0.1', 8003)); s.close(); print('PORT 8003 FREE')"

PARENT_DIR="$(cd .. && pwd)"
SBOM_DIR="$(pwd)"

export HF_HOME="${PARENT_DIR}/.cache/huggingface"
export VLLM_CACHE_ROOT="${SBOM_DIR}/.cache/vllm"
export XDG_CACHE_HOME="${SBOM_DIR}/.cache/xdg"
export HF_HUB_OFFLINE=1

MAX_MODEL_LEN="${LLM_CONTEXT_LEN:-2048}"
echo "[INFO] Using LLM_CONTEXT_LEN=${MAX_MODEL_LEN} | MAX_CONTEXT_ASSETS=${MAX_CONTEXT_ASSETS:-3}"

nohup "${PARENT_DIR}/.venv/bin/vllm" serve Qwen/Qwen3.8-27B-FP8 \
  --host 127.0.0.1 \
  --port 8003 \
  --max-model-len "${MAX_MODEL_LEN}" \
  --max-num-seqs 1 \
  --gpu-memory-utilization 0.38 \
  --language-model-only \
  --enforce-eager \
  --enable-prefix-caching \
  --default-chat-template-kwargs '{"enable_thinking": false}' \
  > logs/vllm_qwen38_edgesbom.log 2>&1 < /dev/null &

VLLM_PID=$!
echo "${VLLM_PID}" > logs/vllm_edgesbom.pid
echo "[INFO] Launched our vLLM PID=${VLLM_PID} on port 8003"

for i in $(seq 1 90); do
  if ! kill -0 "${VLLM_PID}" 2>/dev/null; then
    echo "[ERROR] Our vLLM PID=${VLLM_PID} exited early!"
    tail -n 45 logs/vllm_qwen38_edgesbom.log
    exit 1
  fi
  if curl -s -m 2 http://127.0.0.1:8003/v1/models | grep -q 'Qwen3.8-27B-FP8'; then
    echo "[READY] Qwen3.8-27B-FP8 healthy on port 8003 after $((i*2))s!"
    nvidia-smi | grep -E 'MiB /|python' || true
    exit 0
  fi
  sleep 2
done

echo "[TIMEOUT] Still loading after 180s"
tail -n 35 logs/vllm_qwen38_edgesbom.log
exit 1
