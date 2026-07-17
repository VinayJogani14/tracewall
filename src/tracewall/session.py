"""Append-only session storage and reconstruction.

The event log is the source of truth. Session state (accumulated taint, decision
history) is always *derived* by folding over events — never stored mutably. This
is what makes replay honest: re-folding the same events, or folding them through
a different policy, is deterministic.
"""

from __future__ import annotations

import json
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterator

from . import config
from .schema import EV_SESSION_START, SCHEMA_VERSION

# How long a session's gate entry stays live after its last update. Entries older
# than this are ignored/pruned, so a crashed session can't arm the gate forever.
GATE_TTL_SECONDS = 3600


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"


# Secret *values* to scrub from any recorded string, regardless of the key they
# sit under. Sessions get shared (the HTML viewer is a distribution feature), so
# a recorded key or token must never survive to disk. Patterns are ordered from
# most specific to least; each match is replaced with a typed placeholder.
_VALUE_PATTERNS = [
    # PEM private-key blocks (ssh/tls) -- collapse the whole armored body.
    (re.compile(r"-----BEGIN[^-]*PRIVATE KEY-----.*?-----END[^-]*PRIVATE KEY-----", re.DOTALL), "<redacted:private-key>"),
    (re.compile(r"-----BEGIN OPENSSH PRIVATE KEY-----.*?-----END OPENSSH PRIVATE KEY-----", re.DOTALL), "<redacted:private-key>"),
    # Provider tokens with recognisable prefixes.
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "<redacted:aws-key-id>"),
    (re.compile(r"\b(?:sk|pk|rk)-[A-Za-z0-9_-]{16,}\b"), "<redacted:api-key>"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "<redacted:github-token>"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "<redacted:slack-token>"),
    (re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "<redacted:google-key>"),
    # JWTs (three base64url segments).
    (re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b"), "<redacted:jwt>"),
    # Bearer / Authorization header values.
    (re.compile(r"(?i)\b(bearer|token|authorization)\s+[A-Za-z0-9._~+/=-]{12,}"), r"\1 <redacted>"),
]

# Max characters we keep for any single recorded string. File reads and tool
# outputs can be huge and may embed secrets we do not pattern-match; truncating
# caps the blast radius of a shared session.
_MAX_STR = 4000


def _scrub_value(s: str) -> str:
    for pat, repl in _VALUE_PATTERNS:
        s = pat.sub(repl, s)
    if len(s) > _MAX_STR:
        s = s[:_MAX_STR] + f"... <truncated {len(s) - _MAX_STR} chars>"
    return s


def _redact(obj, needles: list[str]):
    """Recursively redact recorded data. Two layers: blank values whose *key*
    looks secret, and scrub secret-looking *values* (keys, tokens, PEM blocks)
    out of every string so a shared session never leaks credentials."""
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
    if isinstance(obj, str):
        return _scrub_value(obj)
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


def _read_gate_raw(path: Path) -> dict:
    try:
        data = json.loads(path.read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def write_gate(*, armed: bool, session_id: str, allowlist: list[str]) -> None:
    """Publish this session's egress-gate state for the proxy process to read.

    The gate tracks state *per session* so concurrent agents don't clobber each
    other (the proxy arms if ANY live session is armed). Writes are atomic
    (temp + os.replace) so the proxy never reads a half-written file. Best-effort:
    a failure here must never break the hook that is deciding a live tool call.
    """
    path = config.gate_path()
    now = time.time()
    try:
        gate = _read_gate_raw(path)
        sessions = gate.get("sessions", {}) if isinstance(gate.get("sessions"), dict) else {}
        sessions[session_id] = {
            "armed": bool(armed),
            "allowlist": list(allowlist or []),
            "epoch": now,
            "ts": _now(),
        }
        # Drop stale entries so a dead session can't keep the gate armed.
        sessions = {k: v for k, v in sessions.items()
                    if now - float(v.get("epoch", 0)) <= GATE_TTL_SECONDS}
        tmp = path.with_name(path.name + f".tmp.{os.getpid()}")
        tmp.write_text(json.dumps({"sessions": sessions}))
        os.replace(tmp, path)
    except OSError:
        pass


def read_gate() -> dict:
    """Aggregate the live gate: armed if any recent session is armed, with the
    union of their allowlists. Interface stays {'armed': bool, 'allowlist': [..]}."""
    gate = _read_gate_raw(config.gate_path())
    sessions = gate.get("sessions", {})
    if not isinstance(sessions, dict):
        return {"armed": False, "allowlist": []}
    now = time.time()
    recent = [v for v in sessions.values()
              if isinstance(v, dict) and now - float(v.get("epoch", 0)) <= GATE_TTL_SECONDS]
    armed = any(v.get("armed") for v in recent)
    allowlist: list[str] = []
    for v in recent:
        for dom in v.get("allowlist", []):
            if dom not in allowlist:
                allowlist.append(dom)
    return {"armed": armed, "allowlist": allowlist}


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


def select_prunable(
    entries: list[tuple[str, float]],
    *,
    now: float,
    max_age_days: float | None,
    keep_last: int | None,
) -> list[str]:
    """Pure: given (session_id, mtime) pairs, decide which to delete under a
    max-age and/or keep-last policy. A session is deleted if it is older than
    ``max_age_days`` OR falls outside the ``keep_last`` most-recent set."""
    ordered = sorted(entries, key=lambda e: e[1], reverse=True)
    doomed: set[str] = set()
    if keep_last is not None:
        for sid, _ in ordered[keep_last:]:
            doomed.add(sid)
    if max_age_days is not None:
        cutoff = now - max_age_days * 86400
        for sid, mtime in ordered:
            if mtime < cutoff:
                doomed.add(sid)
    return [sid for sid, _ in ordered if sid in doomed]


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
