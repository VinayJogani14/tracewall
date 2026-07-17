"""Environment capture: the raw material for true replay.

Decision-level replay (re-folding events through a policy) proves *what the
firewall would do*. To replay what the *agent* did — diff two runs, or fork a
run with a substitution — you also need what the agent saw and changed: the
contents of files it read and wrote, and the bodies of responses it received.

This module is that capture layer, kept deliberately small: a content-addressed
blob store. Identical content is stored once (keyed by SHA-256), so snapshotting
a file the agent reads ten times costs one blob. Everything is scrubbed for
secrets before it is written — the same guarantee as the event log, since these
blobs travel with a shared session.

v0.2 captures *content* (file pre/post images, response bodies). True bit-for-bit
re-execution in a sandboxed copy of the environment is the v0.4 "diff & fork"
milestone; this is its foundation.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from . import config
from .session import _scrub_value

# Never snapshot a file larger than this (bytes). Agents occasionally touch huge
# artifacts; capturing them would bloat the store for no diffing value.
_MAX_BLOB = 1_000_000


def _hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def put_text(text: str | None) -> str | None:
    """Store a string as a scrubbed blob; return its SHA-256, or None if empty."""
    if text is None:
        return None
    scrubbed = _scrub_value(str(text))
    data = scrubbed.encode("utf-8", "replace")
    sha = _hash(data)
    path = config.blobs_dir() / sha
    if not path.exists():
        try:
            path.write_bytes(data)
        except OSError:
            return None
    return sha


def get_text(sha: str | None) -> str | None:
    if not sha:
        return None
    path = config.blobs_dir() / sha
    try:
        return path.read_bytes().decode("utf-8", "replace")
    except OSError:
        return None


def snapshot_file(path_str: str | None, cwd: str | None = None) -> str | None:
    """Read a file from disk and store its (scrubbed) contents as a blob. Returns
    the blob SHA, or None if the file is absent, unreadable, or too large.
    Best-effort: capture must never break the tool call it is observing."""
    if not path_str:
        return None
    p = Path(path_str).expanduser()
    if not p.is_absolute() and cwd:
        p = Path(cwd) / p
    try:
        if not p.is_file() or p.stat().st_size > _MAX_BLOB:
            return None
        return put_text(p.read_text(errors="replace"))
    except (OSError, ValueError):
        return None
