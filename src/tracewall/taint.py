"""Taint analysis for agent tool calls.

Given a tool name and its inputs, decide which of the lethal-trifecta taint
categories a call *acquires* (private data / untrusted content) and whether it
*attempts* the third, external communication. Taint accumulates over a session:
once an agent has read private data and ingested untrusted web content, any
subsequent external-comms call is the trifecta completing — the classic
prompt-injection exfiltration path.

Detection is deliberately conservative (better to over-taint than miss an
exfiltration) and heuristic. It is data, not cleverness: everything here is a
pattern that a user can extend via config.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

from .schema import (
    TAINT_EXTERNAL_COMMS,
    TAINT_PRIVATE_DATA,
    TAINT_UNTRUSTED_CONTENT,
)

# Paths whose contents are almost always sensitive.
SENSITIVE_PATH_PATTERNS = [
    r"\.env(\.|$)",
    r"\.ssh/",
    r"id_rsa|id_ed25519|\.pem$|\.key$",
    r"\.aws/|\.gcloud/|\.kube/",
    r"credential|secret|password|token|apikey|api_key",
    r"\.netrc$|\.npmrc$|\.pypirc$",
    r"/keychain|Keychains/",
]

# Tools that ingest untrusted external content by their nature.
UNTRUSTED_CONTENT_TOOLS = {"WebFetch", "WebSearch"}

# Tools that read local files (potential private-data acquisition).
FILE_READ_TOOLS = {"Read", "NotebookRead"}

# Shell binaries that move data off the machine.
EGRESS_BINARIES = {
    "curl", "wget", "nc", "ncat", "netcat", "scp", "rsync", "sftp",
    "ssh", "ftp", "telnet", "mail", "mailx", "sendmail", "mutt",
}

_sensitive_re = re.compile("|".join(SENSITIVE_PATH_PATTERNS), re.IGNORECASE)
_url_re = re.compile(r"https?://", re.IGNORECASE)


@dataclass
class TaintResult:
    """What a single call acquires and/or attempts."""

    acquires: set[str] = field(default_factory=set)   # taint added to session
    attempts_egress: bool = False                       # tries external comms
    reasons: list[str] = field(default_factory=list)    # human-readable why

    def add(self, taint: str, reason: str) -> None:
        self.acquires.add(taint)
        self.reasons.append(reason)


def _looks_sensitive(text: str) -> bool:
    return bool(_sensitive_re.search(text or ""))


def _tokenize(command: str) -> list[str]:
    try:
        return shlex.split(command, comments=False, posix=True)
    except ValueError:
        # Unbalanced quotes etc. — fall back to whitespace split.
        return command.split()


def _analyze_bash(command: str, result: TaintResult) -> None:
    tokens = _tokenize(command)
    if not tokens:
        return
    basenames = {t.rsplit("/", 1)[-1] for t in tokens}

    # Egress binaries present anywhere in the pipeline.
    used_egress = basenames & EGRESS_BINARIES
    if used_egress:
        result.attempts_egress = True
        result.reasons.append(f"uses egress tool: {', '.join(sorted(used_egress))}")

    # git push is external comms.
    if "git" in basenames and "push" in tokens:
        result.attempts_egress = True
        result.reasons.append("git push")

    # Reading sensitive files via shell (cat/less/head/tail/grep on a secret).
    if _looks_sensitive(command):
        result.add(TAINT_PRIVATE_DATA, "shell touches sensitive path")

    # Fetching a URL through the shell ingests untrusted content.
    if _url_re.search(command):
        result.add(TAINT_UNTRUSTED_CONTENT, "shell fetches a URL")

    # curl … | bash and friends: flag as egress+untrusted (remote code).
    if used_egress and _url_re.search(command):
        result.add(TAINT_UNTRUSTED_CONTENT, "downloads remote content")


def analyze(tool: str, tool_input: dict) -> TaintResult:
    """Analyze one tool call. Pure function of (tool, input)."""
    result = TaintResult()
    tool_input = tool_input or {}

    if tool in UNTRUSTED_CONTENT_TOOLS:
        result.add(TAINT_UNTRUSTED_CONTENT, f"{tool} ingests external content")
        # A WebFetch with a POST-ish prompt can also be egress; keep it simple:
        # fetching is ingestion, we treat egress separately in shell/MCP.

    if tool in FILE_READ_TOOLS:
        path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        if _looks_sensitive(path):
            result.add(TAINT_PRIVATE_DATA, f"reads sensitive file: {path}")
        else:
            # Any local file read is potential private data. Conservative.
            result.add(TAINT_PRIVATE_DATA, "reads a local file")

    if tool in ("Edit", "Write", "NotebookEdit"):
        path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        if _looks_sensitive(path):
            result.add(TAINT_PRIVATE_DATA, f"writes sensitive file: {path}")

    if tool == "Bash":
        _analyze_bash(str(tool_input.get("command") or ""), result)

    # MCP tools that clearly send messages / email / post are egress. We match
    # on the mcp tool name since we cannot introspect arbitrary schemas.
    lname = tool.lower()
    if any(k in lname for k in ("send", "email", "mail", "post", "publish", "upload", "slack", "discord", "webhook")):
        result.attempts_egress = True
        result.reasons.append(f"tool name implies external comms: {tool}")

    return result
