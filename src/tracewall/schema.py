"""Event schema and shared constants for tracewall.

Sessions are stored as append-only JSONL. Every line is one event. The schema
is versioned so recorded sessions stay replayable as the tool evolves.
"""

from __future__ import annotations

SCHEMA_VERSION = 1

# Event kinds written to a session log.
EV_SESSION_START = "session_start"
EV_TOOL_CALL = "tool_call"       # PreToolUse: agent is about to run a tool
EV_TOOL_RESULT = "tool_result"   # PostToolUse: tool has run, result observed
EV_NOTE = "note"                 # free-form annotation

# The "lethal trifecta" taint categories (Simon Willison's framing).
# An agent session becomes dangerous when it holds all three at once.
TAINT_PRIVATE_DATA = "private_data"          # read sensitive local data
TAINT_UNTRUSTED_CONTENT = "untrusted_content"  # ingested untrusted external text
TAINT_EXTERNAL_COMMS = "external_comms"      # can send data off the machine

TRIFECTA = (TAINT_PRIVATE_DATA, TAINT_UNTRUSTED_CONTENT, TAINT_EXTERNAL_COMMS)

# Policy decisions.
DECISION_ALLOW = "allow"
DECISION_DENY = "deny"
DECISION_ASK = "ask"
DECISION_WARN = "warn"  # audit-mode surrogate for deny (records, but allows)

# Operating modes.
MODE_AUDIT = "audit"      # record + evaluate, never block (zero friction)
MODE_ENFORCE = "enforce"  # actually block denied calls

# Strictness profiles — the "level" a user picks for how much egress to block.
# They are orthogonal to mode: mode decides *whether* a denial is enforced,
# profile decides *what counts as* a denial.
#
#   standard  block only the full lethal trifecta (private + untrusted + egress).
#             The safe default: near-zero false positives, blocks the classic
#             prompt-injection exfiltration path.
#   strict    additionally block egress that carries private data once the
#             session has touched untrusted content, and block any single call
#             that ships a sensitive file straight off the machine.
#   paranoid  additionally block *any* egress once the session holds private
#             data at all, whether or not untrusted content was seen. Highest
#             friction, for shell-access agents run unattended.
PROFILE_STANDARD = "standard"
PROFILE_STRICT = "strict"
PROFILE_PARANOID = "paranoid"
PROFILES = (PROFILE_STANDARD, PROFILE_STRICT, PROFILE_PARANOID)
