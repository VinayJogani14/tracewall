"""Append-only session storage and reconstruction.

The event log is the source of truth. Session state (accumulated taint, decision
history) is always *derived* by folding over events — never stored mutably. This
is what makes replay honest: re-folding the same events, or folding them through
a different policy, is deterministic.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from . import config
from .schema import EV_SESSION_START, SCHEMA_VERSION


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


def _redact(obj, needles: list[str]):
    """Recursively blank out values whose keys look secret. Best-effort."""
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if any(n.lower() in str(k).lower() for n in needles):
                out[k] = "<redacted>"
            else:
                out[k] = _redact(v, needles)
        return out
    if isinstance(obj, list):
        return [_redact(v, needles) for v in obj]
    return obj


def log_path(session_id: str) -> Path:
    safe = "".join(c for c in session_id if c.isalnum() or c in "-_") or "unknown"
    return config.sessions_dir() / f"{safe}.jsonl"


def append(session_id: str, event: dict, redact: list[str] | None = None) -> None:
    """Append one event to a session log, redacting secret-looking fields."""
    event = {"v": SCHEMA_VERSION, "session_id": session_id, "ts": _now(), **event}
    if redact:
        if "input" in event:
            event["input"] = _redact(event["input"], redact)
        if "result" in event:
            event["result"] = _redact(event["result"], redact)
    path = log_path(session_id)
    with path.open("a") as fh:
        fh.write(json.dumps(event, default=str) + "\n")


def read_events(session_id: str) -> list[dict]:
    path = log_path(session_id)
    if not path.exists():
        return []
    events = []
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return events


def iter_sessions() -> Iterator["SessionSummary"]:
    for path in sorted(config.sessions_dir().glob("*.jsonl")):
        sid = path.stem
        events = read_events(sid)
        yield SessionSummary.from_events(sid, events, path)


@dataclass
class SessionSummary:
    session_id: str
    path: Path
    n_events: int = 0
    n_calls: int = 0
    started: str | None = None
    cwd: str | None = None
    taint: set[str] = field(default_factory=set)
    denials: int = 0
    warnings: int = 0

    @classmethod
    def from_events(cls, sid: str, events: list[dict], path: Path) -> "SessionSummary":
        s = cls(session_id=sid, path=path, n_events=len(events))
        for ev in events:
            kind = ev.get("event")
            if kind == EV_SESSION_START:
                s.started = ev.get("ts")
                s.cwd = ev.get("cwd")
            if ev.get("acquired"):
                s.taint.update(ev["acquired"])
            if ev.get("decision") == "deny":
                s.denials += 1
            if ev.get("decision") == "warn":
                s.warnings += 1
            if ev.get("event") == "tool_call":
                s.n_calls += 1
        return s
