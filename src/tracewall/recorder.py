"""Recorder: the glue between a hook event, taint analysis, policy, and storage.

This is what the `tracewall hook` command drives. It is also reused by `replay`
to re-fold a recorded session through a (possibly different) policy without any
live tool ever running — that is the "test a policy against real history"
feature.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from . import capture, session, taint
from .config import Config
from .policy import Decision, evaluate, load_rules
from .schema import (
    EV_SESSION_START,
    EV_TOOL_CALL,
    EV_TOOL_RESULT,
    TAINT_PRIVATE_DATA,
    TAINT_UNTRUSTED_CONTENT,
)


def _raw_input_str(tool_input: dict) -> str:
    try:
        return json.dumps(tool_input, default=str)
    except TypeError:
        return str(tool_input)


def taint_before(events: list[dict]) -> set[str]:
    """Fold recorded events into the taint the session carries so far."""
    acc: set[str] = set()
    for ev in events:
        if ev.get("acquired"):
            acc.update(ev["acquired"])
    return acc


@dataclass
class HandledCall:
    decision: Decision
    acquired: set[str]


def handle_tool_call(
    *,
    cfg: Config,
    session_id: str,
    tool: str,
    tool_input: dict,
    cwd: str | None,
    write: bool = True,
) -> HandledCall:
    """Analyze + decide + (optionally) record one PreToolUse call."""
    prior = session.read_events(session_id)
    if not any(e.get("event") == EV_SESSION_START for e in prior) and write:
        session.append(session_id, {"event": EV_SESSION_START, "cwd": cwd})

    before = taint_before(prior)
    call_taint = taint.analyze(tool, tool_input, profile=cfg.profile)

    # Publish the egress gate for the (separate) proxy process: the session is
    # 'armed' once it holds both private data and untrusted content — the live
    # lethal-trifecta window during which the proxy denies non-allowlisted
    # egress even for a tool we never hooked.
    after = before | call_taint.acquires
    if write:
        armed = {TAINT_PRIVATE_DATA, TAINT_UNTRUSTED_CONTENT} <= after
        session.write_gate(armed=armed, session_id=session_id, allowlist=cfg.egress_allowlist)

    decision = evaluate(
        tool=tool,
        raw_input=_raw_input_str(tool_input),
        taint_before=before,
        call_taint=call_taint,
        rules=load_rules(cfg.rules),
        mode=cfg.mode,
        egress_allowlist=cfg.egress_allowlist,
        profile=cfg.profile,
    )

    # Environment capture: snapshot the file a write is about to change, so its
    # pre-image is on record for diff/replay. Best-effort and scrubbed.
    pre_blob = None
    if write and cfg.capture and tool in ("Write", "Edit", "NotebookEdit"):
        path = tool_input.get("file_path") or tool_input.get("path")
        pre_blob = capture.snapshot_file(path, cwd)

    if write:
        session.append(
            session_id,
            {
                "event": EV_TOOL_CALL,
                "tool": tool,
                "input": tool_input,
                "cwd": cwd,
                "acquired": sorted(call_taint.acquires),
                "attempts_egress": call_taint.attempts_egress,
                "carries_sensitive": call_taint.carries_sensitive,
                "obfuscated": call_taint.obfuscated,
                "taint_reasons": call_taint.reasons,
                "decision": decision.action,
                "rule": decision.rule,
                "reason": decision.reason,
                "trifecta": decision.trifecta,
                "pre_blob": pre_blob,
            },
            redact=cfg.redact,
        )

    return HandledCall(decision=decision, acquired=call_taint.acquires)


def _response_text(tool_response) -> str | None:
    """Extract the textual body from a tool response for capture."""
    if tool_response is None:
        return None
    if isinstance(tool_response, str):
        return tool_response
    if isinstance(tool_response, dict):
        for k in ("content", "output", "stdout", "text", "body", "result"):
            v = tool_response.get(k)
            if isinstance(v, str) and v:
                return v
    return None


def fork_session(orig_id: str, new_id: str, cfg: Config) -> str:
    """Re-execute a recorded session's decisions under a substituted policy,
    producing a new session you can diff against the original. No live tool runs
    — every recorded tool call is re-folded through taint + ``cfg`` (a different
    profile/mode/ruleset), which is the deterministic, safe half of 'fork with a
    substitution'. Substituting the *model* or *prompt* requires re-running the
    agent and is left to harness integration.
    """
    for ev in session.read_events(orig_id):
        if ev.get("event") == EV_TOOL_CALL:
            handle_tool_call(
                cfg=cfg,
                session_id=new_id,
                tool=ev.get("tool", "unknown"),
                tool_input=ev.get("input", {}) or {},
                cwd=ev.get("cwd"),
            )
    return new_id


def handle_tool_result(
    *,
    cfg: Config,
    session_id: str,
    tool: str,
    tool_response,
    tool_input: dict | None = None,
    cwd: str | None = None,
    write: bool = True,
) -> None:
    if not write:
        return

    # Capture the environment the agent observed / produced.
    post_blob = content_blob = None
    if cfg.capture:
        tool_input = tool_input or {}
        if tool in ("Write", "Edit", "NotebookEdit"):
            path = tool_input.get("file_path") or tool_input.get("path")
            post_blob = capture.snapshot_file(path, cwd)
        elif tool in ("Read", "NotebookRead", "WebFetch", "WebSearch"):
            content_blob = capture.put_text(_response_text(tool_response))

    session.append(
        session_id,
        {
            "event": EV_TOOL_RESULT,
            "tool": tool,
            "result": tool_response,
            "post_blob": post_blob,
            "content_blob": content_blob,
        },
        redact=cfg.redact,
    )
