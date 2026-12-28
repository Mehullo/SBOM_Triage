#!/usr/bin/env bash
set -u

cleanup_our_vllm() {
  if [ -f logs/vllm_edgesbom.pid ]; then
    OUR_PID="$(cat logs/vllm_edgesbom.pid)"
    if [[ "${OUR_PID}" =~ ^[0-9]+$ ]]; then
      echo "[CLEANUP] Stopping ONLY our vLLM PID=${OUR_PID} ..."
      kill -TERM "${OUR_PID}" 2>/dev/null || true
      sleep 3
      if kill -0 "${OUR_PID}" 2>/dev/null; then
        kill -KILL "${OUR_PID}" 2>/dev/null || true
      fi
      echo "[CLEANUP] Our vLLM PID=${OUR_PID} stopped."
    fi
  fi
  echo "=== POST-RUN NVIDIA-SMI ==="
  nvidia-smi | grep -E 'MiB /|python' || true
}

trap cleanup_our_vllm EXIT

python experiments/run_qwen38_ceiling.py --limit 15 --mode both
RC=$?
exit "${RC}"
