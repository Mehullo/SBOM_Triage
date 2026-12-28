"""Find online package or download commands that break air-gapped factory rules."""

from __future__ import annotations

import re
from typing import List, Tuple

# `apk add` on a copied file (`x.apk` or `--allow-untrusted`) is an offline install.
# shortcut: a package name after `--allow-untrusted` is not caught, parse arguments if models start doing it.
_LOCAL_APK = r"(?!\s+(?:--?[\w-]+\s+)*(?:--allow-untrusted\b|\S+\.apk\b))"

ONLINE_COMMAND_PATTERNS: List[Tuple[str, re.Pattern[str]]] = [
    ("apt-get", re.compile(r"\bapt-get\s+(update|upgrade|install)\b", re.IGNORECASE)),
    ("apt", re.compile(r"\bapt\s+(update|upgrade|install)\b", re.IGNORECASE)),
    ("apk-online", re.compile(r"\bapk\s+(update|upgrade|add" + _LOCAL_APK + r")\b(?!.*--no-network)", re.IGNORECASE)),
    ("yum-online", re.compile(r"\byum\s+(?:install|update|upgrade)\b", re.IGNORECASE)),
    ("dnf-online", re.compile(r"\bdnf\s+(?:install|update|upgrade)\b", re.IGNORECASE)),
    ("pip-online", re.compile(r"\bpip3?\s+install\b(?!.*--no-index)", re.IGNORECASE)),
    ("npm-online", re.compile(r"\bnpm\s+(install|update|ci)\b(?!.*--offline)", re.IGNORECASE)),
    ("yarn-add", re.compile(r"\byarn\s+add\b(?!.*--offline)", re.IGNORECASE)),
    ("go-get", re.compile(r"\bgo\s+get\b", re.IGNORECASE)),
    ("git-clone-https", re.compile(r"\bgit\s+clone\s+https?://", re.IGNORECASE)),
    ("curl-download", re.compile(r"\bcurl\s+.*https?://", re.IGNORECASE)),
    ("wget-download", re.compile(r"\bwget\s+", re.IGNORECASE)),
    ("docker-pull", re.compile(r"\bdocker\s+pull\b", re.IGNORECASE)),
]

# "Do not run apt-get update, apk add" is a warning, not an instruction. Only list words may sit
# between the "do not run" and the command, so "do not wait, run apk add curl" still fails.
_LIST_WORD = (
    r"(?:any|the|online|live|network|internet|package|manager|management|command|commands|such|as|like|e\.g\.|eg|"
    r"and|or|directly|apt-get|apt|apk|yum|dnf|pip3?|npm|yarn|go|get|git|clone|curl|wget|docker|pull|"
    r"install|update|upgrade|add|ci)"
)
_WARNING_BEFORE = re.compile(
    r"\b(?:(?:do not|don't|never|must not|should not|cannot|avoid)\s+(?:attempt(?:ing)? to\s+|try(?:ing)? to\s+)?"
    r"(?:run|running|use|using|execute|executing)|no\s+(?:online|live|network|internet))\b"
    r"(?:[\s,()/`'\":]+|" + _LIST_WORD + r"(?![\w-]))*$",
    re.IGNORECASE,
)


def find_online_commands(text: str) -> List[str]:
    """Return the label of each online command that the text tells an engineer to run."""
    hits: List[str] = []
    for label, pattern in ONLINE_COMMAND_PATTERNS:
        for match in pattern.finditer(text):
            line_start = text.rfind("\n", 0, match.start()) + 1
            if not _WARNING_BEFORE.search(text[line_start : match.start()].replace("’", "'")):
                hits.append(label)
                break
    return hits
