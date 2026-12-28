"""Upload local EdgeSBOM-Triage files to the remote NVIDIA DGX Jupyter server.

Uses the Jupyter Contents REST API (no SSH required) and strictly enforces that
all remote writes stay confined inside `Mehul/EdgeSBOM-Triage/`.

Usage:
    python scripts/sync_to_dgx.py --file src/01_collect_inputs.sh
    python scripts/sync_to_dgx.py --all
"""

from __future__ import annotations

import argparse
import base64
import os
import posixpath
import sys
from pathlib import Path

import requests
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
ALLOWED_SYNC_DIRS = ("src", "experiments", "scripts", "tests", "data")
ALLOWED_ROOT_FILES = ("requirements.txt", "README.md", "PROGRESS.md", "LIMITATIONS.md")
SKIP_SUFFIXES = (".db", ".sqlite", ".sqlite3", ".gguf", ".zip", ".gz", ".pyc", ".log")
SKIP_NAMES = (".env", ".DS_Store", "Thumbs.db")


def get_dgx_config() -> tuple[str, str, str]:
    load_dotenv(REPO_ROOT / ".env")
    base_url = os.getenv("DGX_JUPYTER_URL", "").rstrip("/")
    token = os.getenv("DGX_JUPYTER_TOKEN", "")
    remote_root = os.getenv("DGX_REMOTE_ROOT", "Mehul/EdgeSBOM-Triage").strip("/")

    if not base_url or not token:
        raise RuntimeError(
            "Missing DGX_JUPYTER_URL or DGX_JUPYTER_TOKEN in .env. "
            "Copy .env.example to .env and populate your credentials."
        )
    if "Mehul/EdgeSBOM-Triage" not in remote_root or not (
        remote_root.endswith("Mehul/EdgeSBOM-Triage") or "/Mehul/EdgeSBOM-Triage/" in remote_root
    ):
        raise ValueError(
            f"Sandbox violation: DGX_REMOTE_ROOT must stay inside Mehul/EdgeSBOM-Triage, got '{remote_root}'."
        )
    return base_url, token, remote_root


def assert_safe_remote_path(remote_path: str, remote_root: str) -> str:
    normalized = posixpath.normpath(remote_path).lstrip("/")
    if normalized != remote_root and not normalized.startswith(remote_root + "/"):
        raise ValueError(f"Sandbox violation: refusing write outside {remote_root}: {normalized}")
    return normalized


def ensure_remote_dir(session: requests.Session, api_base: str, remote_dir: str, remote_root: str) -> None:
    parts = assert_safe_remote_path(remote_dir, remote_root).split("/")
    # Create progressively starting from remote_root
    root_parts = remote_root.split("/")
    for idx in range(len(root_parts), len(parts) + 1):
        sub_dir = "/".join(parts[:idx])
        url = f"{api_base}/{sub_dir}"
        resp = session.get(url, params={"content": 0}, timeout=20)
        if resp.status_code == 200:
            continue
        put_resp = session.put(url, json={"type": "directory"}, timeout=20)
        put_resp.raise_for_status()


def upload_file(session: requests.Session, api_base: str, local_path: Path, remote_root: str) -> None:
    rel_posix = local_path.resolve().relative_to(REPO_ROOT).as_posix()
    remote_path = assert_safe_remote_path(f"{remote_root}/{rel_posix}", remote_root)
    remote_parent = posixpath.dirname(remote_path)
    ensure_remote_dir(session, api_base, remote_parent, remote_root)

    raw_bytes = local_path.read_bytes()
    payload = {
        "type": "file",
        "format": "base64",
        "content": base64.b64encode(raw_bytes).decode("ascii"),
    }
    resp = session.put(f"{api_base}/{remote_path}", json=payload, timeout=60)
    resp.raise_for_status()
    print(f"[OK] Uploaded {rel_posix} -> {remote_path} ({len(raw_bytes):,} bytes)")


def collect_all_files() -> list[Path]:
    files: list[Path] = []
    for name in ALLOWED_ROOT_FILES:
        p = REPO_ROOT / name
        if p.is_file():
            files.append(p)
    for folder in ALLOWED_SYNC_DIRS:
        base = REPO_ROOT / folder
        if not base.exists():
            continue
        for p in sorted(base.rglob("*")):
            if not p.is_file():
                continue
            if p.name in SKIP_NAMES or p.suffix.lower() in SKIP_SUFFIXES:
                continue
            if "__pycache__" in p.parts or "raw" in p.parts:
                continue
            files.append(p)
    return files


def main() -> int:
    parser = argparse.ArgumentParser(description="Sync EdgeSBOM-Triage code/configs to remote DGX.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", type=str, help="Relative path to a single file to upload.")
    group.add_argument("--all", action="store_true", help="Upload all code, scripts, and lightweight data files.")
    args = parser.parse_args()

    base_url, token, remote_root = get_dgx_config()
    api_base = f"{base_url}/api/contents"
    session = requests.Session()
    session.headers.update({"Authorization": f"token {token}"})

    targets = [REPO_ROOT / args.file] if args.file else collect_all_files()
    for target in targets:
        if not target.is_file():
            print(f"[SKIP] Not found: {target}", file=sys.stderr)
            continue
        upload_file(session, api_base, target, remote_root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
