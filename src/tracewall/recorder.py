"""Recorder: the glue between a hook event, taint analysis, policy, and storage.

This is what the `tracewall hook` command drives. It is also reused by `replay`
to re-fold a recorded session through a (possibly different) policy without any
live tool ever running — that is the "test a policy against real history"
feature.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from . import session, taint
from .config import Config
from .policy import Decision, evaluate, load_rules
from .schema import (
    EV_SESSION_START,
    EV_TOOL_CALL,
    EV_TOOL_RESULT,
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
    call_taint = taint.analyze(tool, tool_input)
    decision = evaluate(
        tool=tool,
        raw_input=_raw_input_str(tool_input),
        taint_before=before,
        call_taint=call_taint,
        rules=load_rules(cfg.rules),
        mode=cfg.mode,
        egress_allowlist=cfg.egress_allowlist,
    )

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
                "taint_reasons": call_taint.reasons,
                "decision": decision.action,
                "rule": decision.rule,
                "reason": decision.reason,
                "trifecta": decision.trifecta,
            },
            redact=cfg.redact,
        )

    return HandledCall(decision=decision, acquired=call_taint.acquires)


def handle_tool_result(
    *, cfg: Config, session_id: str, tool: str, tool_response, write: bool = True
) -> None:
    if not write:
        return
    session.append(
        session_id,
        {"event": EV_TOOL_RESULT, "tool": tool, "result": tool_response},
        redact=cfg.redact,
    )
