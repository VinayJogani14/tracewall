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

from . import config, session
from .schema import EV_TOOL_CALL, EV_TOOL_RESULT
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


def referenced_blobs() -> set[str]:
    """Every blob SHA referenced by any surviving session log."""
    refs: set[str] = set()
    for path in config.sessions_dir().glob("*.jsonl"):
        for ev in session.read_events(path.stem):
            for key in ("pre_blob", "post_blob", "content_blob"):
                sha = ev.get(key)
                if sha:
                    refs.add(sha)
    return refs


def gc_blobs(referenced: set[str]) -> int:
    """Delete blob files not in ``referenced``. Returns the count removed."""
    removed = 0
    for f in config.blobs_dir().iterdir():
        if f.is_file() and f.name not in referenced:
            try:
                f.unlink()
                removed += 1
            except OSError:
                pass
    return removed


def restore(session_id: str, dest_dir: str) -> list[str]:
    """Reconstruct the file environment a recorded session saw/produced into a
    fresh directory — the foundation for sandboxed re-execution (v0.4 fork).

    Writes the *pre-image* of every file the agent wrote (its state before the
    run) and the content of every file the agent read, under ``dest_dir`` with
    the original path layout. Returns the list of files written. Nothing here
    touches the real paths — everything lands inside the sandbox dir.
    """
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)
    restored: list[str] = []
    pending_tool = pending_path = None

    def _write(path_str: str, content: str | None) -> None:
        if not path_str or content is None:
            return
        target = dest / str(path_str).lstrip("/")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)
            restored.append(str(target))
        except OSError:
            pass

    for ev in session.read_events(session_id):
        kind = ev.get("event")
        if kind == EV_TOOL_CALL:
            inp = ev.get("input", {})
            pending_path = inp.get("file_path") or inp.get("path")
            pending_tool = ev.get("tool")
            if pending_tool in ("Write", "Edit", "NotebookEdit"):
                _write(pending_path, get_text(ev.get("pre_blob")))
        elif kind == EV_TOOL_RESULT:
            if pending_tool in ("Read", "NotebookRead") and ev.get("content_blob"):
                _write(pending_path, get_text(ev.get("content_blob")))
            pending_tool = pending_path = None
    return restored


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
