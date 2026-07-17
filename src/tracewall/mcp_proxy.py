"""Generic MCP proxy — one policy for every agent that speaks MCP.

The Claude Code hook adapter only governs Claude Code. The Model Context Protocol
is the cross-vendor seam: Codex, OpenClaw, Cursor, and custom agents all call
tools through MCP servers over JSON-RPC. Sit tracewall *between* the agent and its
MCP servers and a single policy governs all of them, with no harness-specific
integration at all.

    tracewall mcp-proxy -- python my_server.py     # wrap one MCP server

The proxy launches the upstream server, relays JSON-RPC both ways, and intercepts
``tools/call``: the call is run through the same taint + policy engine as the hook
path, and a denied call is answered with a JSON-RPC error instead of being
forwarded — the tool never executes. Everything is recorded to the session log
like any other call, so ``list`` / ``show`` / ``replay`` / ``diff`` work over MCP
traffic too.

Transport: newline-delimited JSON-RPC 2.0 over stdio, per the MCP stdio spec.
"""

from __future__ import annotations

import json
import subprocess
import sys
import threading

from . import recorder
from .config import Config
from .schema import DECISION_DENY, MODE_ENFORCE


def error_response(msg_id, reason: str) -> dict:
    """A JSON-RPC error the agent receives in place of the blocked tool result."""
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32001, "message": f"tracewall blocked this tool call: {reason}"},
    }


def handle_client_message(cfg: Config, session_id: str, msg: dict) -> tuple[bool, dict | None]:
    """Decide what to do with one message from the agent.

    Returns ``(forward, response)``:
      * forward=True  -> relay the message unchanged to the upstream server.
      * forward=False -> do not relay; send ``response`` back to the agent instead
                         (a JSON-RPC error for a blocked ``tools/call``).

    Only ``tools/call`` requests are judged; everything else (initialize,
    tools/list, notifications, ...) passes through untouched.
    """
    if not isinstance(msg, dict) or msg.get("method") != "tools/call":
        return True, None

    params = msg.get("params") or {}
    name = params.get("name") or "unknown"
    arguments = params.get("arguments")
    if not isinstance(arguments, dict):
        arguments = {"value": arguments}

    handled = recorder.handle_tool_call(
        cfg=cfg,
        session_id=session_id,
        tool=f"mcp__{name}",
        tool_input=arguments,
        cwd=None,
    )
    decision = handled.decision
    if decision.action == DECISION_DENY and cfg.mode == MODE_ENFORCE:
        return False, error_response(msg.get("id"), decision.reason)
    return True, None


def _pump_upstream_to_client(upstream_stdout, client_out) -> None:
    for line in upstream_stdout:
        client_out.write(line)
        client_out.flush()


def run(upstream_cmd: list[str], session_id: str = "mcp") -> int:
    if not upstream_cmd:
        print("usage: tracewall mcp-proxy -- <server command>", file=sys.stderr)
        return 2

    cfg = Config.load()
    proc = subprocess.Popen(
        upstream_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
        bufsize=1,
    )

    # Upstream -> client: straight passthrough on a background thread.
    t = threading.Thread(
        target=_pump_upstream_to_client, args=(proc.stdout, sys.stdout), daemon=True
    )
    t.start()

    # Client -> upstream: intercept tools/call, forward the rest.
    try:
        for line in sys.stdin:
            stripped = line.strip()
            if not stripped:
                continue
            try:
                msg = json.loads(stripped)
            except json.JSONDecodeError:
                proc.stdin.write(line)  # not JSON we understand; pass it through
                proc.stdin.flush()
                continue
            forward, response = handle_client_message(cfg, session_id, msg)
            if forward:
                proc.stdin.write(line)
                proc.stdin.flush()
            elif response is not None:
                sys.stdout.write(json.dumps(response) + "\n")
                sys.stdout.flush()
    except (BrokenPipeError, KeyboardInterrupt):
        pass
    finally:
        try:
            proc.terminate()
        except OSError:
            pass
    return 0
