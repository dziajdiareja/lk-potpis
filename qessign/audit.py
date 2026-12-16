"""Append-only signing log (JSONL), one record per file.

Answers "did I sign that, and when?". It is an operational convenience,
not legal evidence: the signature inside the PDF is the evidence. Never
the PIN, never key material.
"""

import datetime
import json
import os
from pathlib import Path

from . import resources


def now_iso() -> str:
    return datetime.datetime.now().astimezone().isoformat(timespec="seconds")


def append(record: dict, path: Path | None = None) -> None:
    """One record, readable and writable by this user only (0600): it names
    who signed what, and a log moved out of ~/Library keeps that."""
    path = path or resources.audit_log_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    if os.fstat(fd).st_mode & 0o077:
        os.fchmod(fd, 0o600)                 # a log written before this rule
    with os.fdopen(fd, "a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": now_iso(), **record}, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
