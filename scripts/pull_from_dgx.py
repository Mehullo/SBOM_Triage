"""Pull outputs, charts, checklists, and logs from the remote NVIDIA DGX Jupyter server.

Uses the Jupyter Contents REST API (no SSH required) and strictly confines all
reads to `Mehul/EdgeSBOM-Triage/`.

Usage:
    python scripts/pull_from_dgx.py --remote outputs
    python scripts/pull_from_dgx.py --remote logs/run.log
"""

from __future__ import annotations

import argparse
import base64
import os
import posixpath
from pathlib import Path

import requests
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent


def get_dgx_config() -> tuple[str, str, str]:
    load_dotenv(REPO_ROOT / ".env")
    base_url = os.getenv("DGX_JUPYTER_URL", "").rstrip("/")
    token = os.getenv("DGX_JUPYTER_TOKEN", "")
    remote_root = os.getenv("DGX_REMOTE_ROOT", "Mehul/EdgeSBOM-Triage").strip("/")

    if not base_url or not token:
        raise RuntimeError("Missing DGX_JUPYTER_URL or DGX_JUPYTER_TOKEN in .env.")
    if "Mehul/EdgeSBOM-Triage" not in remote_root or not (
        remote_root.endswith("Mehul/EdgeSBOM-Triage") or "/Mehul/EdgeSBOM-Triage/" in remote_root
    ):
        raise ValueError(f"Sandbox violation: DGX_REMOTE_ROOT must stay inside Mehul/EdgeSBOM-Triage, got '{remote_root}'.")
    return base_url, token, remote_root


def assert_safe_remote_path(remote_path: str, remote_root: str) -> str:
    normalized = posixpath.normpath(remote_path).lstrip("/")
    if normalized != remote_root and not normalized.startswith(remote_root + "/"):
        raise ValueError(f"Sandbox violation: refusing access outside {remote_root}: {normalized}")
    return normalized


def pull_entry(session: requests.Session, api_base: str, remote_path: str, remote_root: str) -> None:
    safe_path = assert_safe_remote_path(remote_path, remote_root)
    resp = session.get(f"{api_base}/{safe_path}", params={"content": 1}, timeout=60)
    resp.raise_for_status()
    item = resp.json()

    if item["type"] == "directory":
        for child in item.get("content", []):
            pull_entry(session, api_base, child["path"], remote_root)
        return

    rel_path = safe_path[len(remote_root) :].lstrip("/")
    local_target = REPO_ROOT / rel_path
    local_target.parent.mkdir(parents=True, exist_ok=True)

    fmt = item.get("format")
    content = item.get("content", "")
    if fmt == "base64":
        raw_bytes = base64.b64decode(content)
    elif fmt == "text":
        raw_bytes = content.encode("utf-8")
    else:
        # Fallback: request raw base64 format explicitly
        raw_resp = session.get(
            f"{api_base}/{safe_path}",
            params={"content": 1, "type": "file", "format": "base64"},
            timeout=60,
        )
        raw_resp.raise_for_status()
        raw_bytes = base64.b64decode(raw_resp.json()["content"])

    local_target.write_bytes(raw_bytes)
    print(f"[OK] Pulled {safe_path} -> {rel_path} ({len(raw_bytes):,} bytes)")


def main() -> int:
    parser = argparse.ArgumentParser(description="Pull artifacts from remote DGX into local repo.")
    parser.add_argument(
        "--remote",
        required=True,
        help="Path relative to Mehul/EdgeSBOM-Triage (e.g. 'outputs' or 'logs/run.log').",
    )
    args = parser.parse_args()

    base_url, token, remote_root = get_dgx_config()
    api_base = f"{base_url}/api/contents"
    session = requests.Session()
    session.headers.update({"Authorization": f"token {token}"})

    target_remote = f"{remote_root}/{args.remote.strip('/')}"
    pull_entry(session, api_base, target_remote, remote_root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
