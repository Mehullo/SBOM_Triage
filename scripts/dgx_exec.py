"""Execute a shell command inside `Mehul/EdgeSBOM-Triage/` on the remote DGX via Jupyter Terminal API.

Creates an ephemeral terminal (`POST /api/terminals`), connects over WebSocket,
runs the command strictly inside `DGX_REMOTE_ROOT`, captures stdout/stderr and
exit code using unique sentinel markers, and deletes ONLY the terminal it created.

Usage:
    python scripts/dgx_exec.py "pwd && ls -la"
    python scripts/dgx_exec.py --timeout 600 "bash src/01_collect_inputs.sh"
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import uuid
from pathlib import Path

import requests
import websocket
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07|\r")


def get_dgx_config() -> tuple[str, str, str]:
    load_dotenv(REPO_ROOT / ".env")
    base_url = os.getenv("DGX_JUPYTER_URL", "").rstrip("/")
    token = os.getenv("DGX_JUPYTER_TOKEN", "")
    remote_root = os.getenv("DGX_REMOTE_ROOT", "rehan1/Mehul/EdgeSBOM-Triage").strip("/")
    if not base_url or not token:
        raise RuntimeError("Missing DGX_JUPYTER_URL or DGX_JUPYTER_TOKEN in .env.")
    if "Mehul/EdgeSBOM-Triage" not in remote_root:
        raise ValueError(
            f"Sandbox violation: DGX_REMOTE_ROOT must be inside Mehul/EdgeSBOM-Triage, got '{remote_root}'."
        )
    return base_url, token, remote_root


def run_remote_command(cmd: str, timeout: int = 300) -> int:
    base_url, token, remote_root = get_dgx_config()
    headers = {"Authorization": f"token {token}"}
    ws_base = base_url.replace("https://", "wss://").replace("http://", "ws://")

    t_resp = requests.post(f"{base_url}/api/terminals", headers=headers, timeout=20)
    t_resp.raise_for_status()
    term_name = t_resp.json()["name"]

    tag = uuid.uuid4().hex[:10]
    start_marker = f"__ESBOM_START_{tag}__"
    end_marker = f"__ESBOM_END_{tag}_RC="

    # Find remote_root relative to home or current dir and execute cleanly
    wrapped = (
        f"export PAGER=cat; "
        f"SBOM_DIR=''; "
        f"for d in \"$PWD/{remote_root}\" \"$HOME/{remote_root}\" \"/workspace/{remote_root}\" \"/{remote_root}\"; do "
        f"  if [ -d \"$d\" ]; then SBOM_DIR=\"$d\"; break; fi; "
        f"done; "
        f"echo '{start_marker}'; "
        f"if [ -z \"$SBOM_DIR\" ]; then "
        f"  echo '[ERROR] Remote sandbox not found: {remote_root} (PWD='\"$PWD\"')'; "
        f"  __rc=2; "
        f"else "
        f"  cd \"$SBOM_DIR\" && export PATH=\"$SBOM_DIR/bin:$SBOM_DIR/.venv/bin:$PATH\" "
        f"  && export HF_HOME=\"$SBOM_DIR/.cache/huggingface\"; "
        f"  ( {cmd} ); __rc=$?; "
        f"fi; "
        f"echo '{end_marker}'\"$__rc\"'__'\n"
    )

    ws = None
    buf = ""
    exit_code = 1
    try:
        ws_url = f"{ws_base}/terminals/websocket/{term_name}?token={token}"
        ws = websocket.create_connection(ws_url, timeout=timeout)
        ws.send(json.dumps(["stdin", wrapped]))

        end_re = re.compile(re.escape(end_marker) + r"(\d+)__")
        while True:
            raw = ws.recv()
            msg = json.loads(raw)
            if msg[0] == "stdout":
                buf += msg[1]
                clean = ANSI_RE.sub("", buf)
                if start_marker in clean:
                    after_start = clean.split(start_marker, 1)[1]
                    # Avoid echoing the command definition itself (which ends with '$__rc')
                    m = end_re.search(after_start)
                    if m:
                        # Print output strictly between start_marker line and end_marker
                        body = after_start[: m.start()].lstrip("\n")
                        sys.stdout.write(body)
                        sys.stdout.flush()
                        exit_code = int(m.group(1))
                        break
    finally:
        if ws is not None:
            try:
                ws.close()
            except Exception:
                pass
        try:
            requests.delete(f"{base_url}/api/terminals/{term_name}", headers=headers, timeout=10)
        except Exception:
            pass

    return exit_code


def main() -> int:
    parser = argparse.ArgumentParser(description="Run a shell command inside Mehul/EdgeSBOM-Triage on DGX.")
    parser.add_argument("cmd", help="Bash command string to execute.")
    parser.add_argument("--timeout", type=int, default=300, help="Websocket timeout in seconds.")
    args = parser.parse_args()
    return run_remote_command(args.cmd, timeout=args.timeout)


if __name__ == "__main__":
    raise SystemExit(main())
