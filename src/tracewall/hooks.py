"""Claude Code hook protocol adapter.

Claude Code invokes a hook command, passing a JSON event on stdin and reading a
JSON decision on stdout (plus an exit code). We support PreToolUse (decision
point) and PostToolUse (result observation). The same adapter shape works for
any harness that can shell out on tool calls; only this parsing layer is
Claude-specific.

Reference payloads
------------------
PreToolUse stdin:
    {"session_id","transcript_path","cwd","hook_event_name":"PreToolUse",
     "tool_name","tool_input":{...}}
PostToolUse stdin: adds "tool_response".

PreToolUse stdout (to allow/deny):
    {"hookSpecificOutput":{"hookEventName":"PreToolUse",
      "permissionDecision":"allow|deny|ask","permissionDecisionReason":"..."}}
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from .schema import DECISION_ALLOW, DECISION_ASK, DECISION_DENY


@dataclass
class HookEvent:
    kind: str            # "PreToolUse" | "PostToolUse" | other
    session_id: str
    tool: str
    tool_input: dict
    tool_response: dict | None
    cwd: str | None
    raw: dict

    @classmethod
    def parse(cls, payload: dict) -> "HookEvent":
        return cls(
            kind=payload.get("hook_event_name", "unknown"),
            session_id=str(payload.get("session_id") or "unknown"),
            tool=payload.get("tool_name", "unknown"),
            tool_input=payload.get("tool_input") or {},
            tool_response=payload.get("tool_response"),
            cwd=payload.get("cwd"),
            raw=payload,
        )


def read_stdin(stream) -> dict:
    data = stream.read()
    if not data.strip():
        return {}
    try:
        return json.loads(data)
    except json.JSONDecodeError:
        return {}


def pretooluse_output(decision: str, reason: str) -> dict:
    """Build the PreToolUse stdout payload. tracewall maps warn -> allow so the
    call still runs in audit mode (the warning is recorded, not enforced)."""
    perm = decision if decision in (DECISION_ALLOW, DECISION_DENY, DECISION_ASK) else DECISION_ALLOW
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": perm,
            "permissionDecisionReason": reason,
        }
    }
