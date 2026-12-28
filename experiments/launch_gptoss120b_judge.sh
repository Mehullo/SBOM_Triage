#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Safe DGX launcher for openai/gpt-oss-120b LLM-as-a-Judge (port 8004)
#
# REMINDER: After this finishes, hand-score these EXACT 5 alerts for human-judge
# agreement in outputs/judge_human_check_5alerts.md:
#   Rank #1  (CVE-2026-40200, musl, NO_FIX_AVAILABLE)
#   Rank #3  (CVE-2026-10536, curl, NO_FIX_AVAILABLE)
#   Rank #5  (CVE-2024-2398,  libcurl, fix 8.7.1-r0)
#   Rank #10 (CVE-2024-45491, libexpat, fix 2.6.3-r0)
#   Rank #13 (CVE-2026-111497, node@16.20.2 -> 11.0.0)
# ==============================================================================

MIN_FREE_MIB=67584  # ~66 GB free required for 61 GB gpt-oss-120b + KV cache
PORT=8004

FREE_MIB="$(nvidia-smi | awk '/MiB \// {gsub(/MiB/,"",$9); gsub(/MiB/,"",$11); print $11-$9; exit}' || true)"
if [ -z "${FREE_MIB}" ]; then
  echo "[STOP] Could not parse free VRAM from nvidia-smi. Refusing to launch."
  exit 1
fi
echo "[CHECK] Free VRAM on MIG slice: ${FREE_MIB} MiB (need >= ${MIN_FREE_MIB} MiB)"
if [ "${FREE_MIB}" -lt "${MIN_FREE_MIB}" ]; then
  echo "[STOP] Not enough free VRAM for openai/gpt-oss-120b (61 GB weights). Wait for a quieter window."
  exit 2
fi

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
    echo "[CLEANUP] Stopping ONLY our gpt-oss-120b vLLM PID=${VLLM_PID} ..."
    kill -TERM "${VLLM_PID}" 2>/dev/null || true
    sleep 3
    if kill -0 "${VLLM_PID}" 2>/dev/null; then
      kill -KILL "${VLLM_PID}" 2>/dev/null || true
    fi
  fi
  echo "=================================================================="
  echo "REMINDER: Hand-score Ranks #1, #3, #5, #10, #13 in:"
  echo "  outputs/judge_human_check_5alerts.md"
  echo "=================================================================="
}
trap cleanup_our_vllm EXIT

nohup "${PARENT_DIR}/.venv/bin/vllm" serve openai/gpt-oss-120b \
  --host 127.0.0.1 \
  --port "${PORT}" \
  --max-model-len 4096 \
  --max-num-seqs 32 \
  --gpu-memory-utilization 0.90 \
  --enable-prefix-caching \
  > logs/vllm_gptoss120b_judge.log 2>&1 < /dev/null &

VLLM_PID=$!
echo "${VLLM_PID}" > logs/vllm_gptoss_judge.pid
echo "[INFO] Launched our gpt-oss-120b judge PID=${VLLM_PID} on port ${PORT}"

for i in $(seq 1 120); do
  if ! kill -0 "${VLLM_PID}" 2>/dev/null; then
    echo "[ERROR] Our vLLM PID=${VLLM_PID} exited early!"
    tail -n 40 logs/vllm_gptoss120b_judge.log
    exit 1
  fi
  if curl -s -m 2 "http://127.0.0.1:${PORT}/v1/models" | grep -q 'gpt-oss-120b'; then
    echo "[READY] gpt-oss-120b healthy on port ${PORT} after $((i*3))s!"
    break
  fi
  sleep 3
done

python src/05_llm_judge_gptoss.py --base-url "http://127.0.0.1:${PORT}/v1" --limit 15
