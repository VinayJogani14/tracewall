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

Hardening note
--------------
A firewall that only recognises ``curl -X POST`` is theatre. The bypasses this
module is built to survive are captured as executable regressions in
``tests/test_attacks.py`` — every hole found gets a test, and the test proves it
stays closed. The moves we defend against:

  * shell obfuscation of the egress binary (``cur\\l``, ``c""url``, ``/usr/bin/curl``)
  * interpreters used as network clients (``python -c 'import urllib...'``, node, perl, ruby, php)
  * bash's ``/dev/tcp`` and ``/dev/udp`` pseudo-devices (no external binary at all)
  * encode-then-send obfuscation (``base64 secret | curl``, ``xxd``, ``openssl enc``)
  * DNS-channel exfiltration (``dig``, ``nslookup``, ``host``)
  * shipping a sensitive file directly (``curl -d @~/.ssh/id_rsa``)

Multi-step splits (write a secret to /tmp, "innocently" upload it later) are
caught not here but by session-level taint accumulation: the read taints the
whole session, so the later send still completes the trifecta.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field

from .schema import (
    PROFILE_PARANOID,
    PROFILE_STANDARD,
    PROFILE_STRICT,
    TAINT_EXTERNAL_COMMS,
    TAINT_PRIVATE_DATA,
    TAINT_UNTRUSTED_CONTENT,
)

# Paths whose contents are almost always sensitive. Matched against a
# forward-slash-normalised copy of the text (see _norm_path), so Windows paths
# like C:\Users\me\.ssh\id_rsa are covered by the same patterns.
SENSITIVE_PATH_PATTERNS = [
    r"\.env(\.|$|\b)",
    r"\.ssh/",
    r"id_rsa|id_ed25519|id_ecdsa|id_dsa|\.pem\b|\.key\b|\.p12\b|\.pfx\b|\.ppk\b",
    r"\.aws/|\.gcloud/|\.config/gcloud|\.kube/|\.docker/config|\.azure/",
    r"credential|secret|password|passwd|token|apikey|api_key|private[_-]?key",
    r"\.netrc\b|_netrc\b|\.npmrc\b|\.pypirc\b|\.git-credentials\b",
    r"/keychain|Keychains/|\.gnupg/",
    r"shadow\b|/etc/passwd",
    # Windows credential / hive locations.
    r"AppData/Roaming/gcloud|AppData/.*[Cc]redential|ntuser\.dat|/sam\b|/security\b",
]

# Tools that ingest untrusted external content by their nature.
UNTRUSTED_CONTENT_TOOLS = {"WebFetch", "WebSearch"}

# Locations whose contents originated *outside* the user's own project — a
# download, a temp file, third-party dependency code. Reading one of these is
# ingesting untrusted content just as surely as fetching a URL: a prompt
# injection can ride in on a cloned repo, a downloaded doc, or a poisoned
# dependency (cf. the postmark-mcp supply-chain attack). Without this, the lethal
# trifecta could be completed via a file read and never be detected.
UNTRUSTED_PATH_PATTERNS = [
    r"/Downloads/",
    r"/tmp/|/var/tmp/|/private/tmp/|/var/folders/",
    r"/node_modules/|/site-packages/|/vendor/|/\.cargo/|/\.gradle/",
    r"/\.cache/|/Caches/",
    # Windows temp locations.
    r"AppData/Local/Temp/|/Windows/Temp/",
]
_untrusted_path_re = re.compile("|".join(UNTRUSTED_PATH_PATTERNS), re.IGNORECASE)

# Tools that read local files (potential private-data acquisition).
FILE_READ_TOOLS = {"Read", "NotebookRead"}

# Shell binaries that move data off the machine. Basenames only — path prefixes
# and shell escapes are normalised away before we look these up.
EGRESS_BINARIES = {
    # transfer / HTTP clients
    "curl", "wget", "http", "https", "httpie", "xh", "curlie", "aria2c",
    "nc", "ncat", "netcat", "socat",
    "scp", "rsync", "sftp", "ssh", "ftp", "tftp", "telnet",
    # mail
    "mail", "mailx", "sendmail", "mutt", "msmtp", "swaks",
    # DNS-channel exfiltration
    "dig", "nslookup", "host",
}

# Interpreters that can open a socket in one line. Flagged as egress only when
# the command also contains networking keywords (see NET_KEYWORDS).
INTERPRETERS = {
    "python", "python2", "python3", "perl", "ruby", "node", "nodejs",
    "php", "deno", "bun", "rscript", "osascript", "pwsh", "powershell",
}

# Networking primitives that betray an interpreter (or a bash redirect) is
# talking to the network.
NET_KEYWORDS = re.compile(
    r"urllib|urlopen|requests\.|httpx|http\.client|http\.server|smtplib|"
    r"ftplib|socket\.|socketserver|net/http|net::http|lwp|useragent|"
    r"file_get_contents|fsockopen|curl_exec|xmlhttprequest|fetch\(|axios|"
    r"invoke-webrequest|invoke-restmethod|system\.net|/dev/(tcp|udp)/",
    re.IGNORECASE,
)

# Encoders that turn a secret into innocuous-looking bytes before it leaves.
ENCODERS = {"base64", "base32", "xxd", "od", "hexdump", "uuencode", "gzip", "gpg", "openssl"}

# Tool-name segments that imply the tool sends data off the machine.
EGRESS_NAME_TOKENS = {
    "send", "email", "mail", "post", "publish", "upload", "push",
    "slack", "discord", "telegram", "webhook", "notify", "sms",
    "tweet", "message", "comment", "exfiltrate",
}

_sensitive_re = re.compile("|".join(SENSITIVE_PATH_PATTERNS), re.IGNORECASE)
# A scheme-bearing URL means the agent talked to an HTTP(S)/FTP endpoint, whose
# response is untrusted content. We deliberately do NOT treat a bare host in an
# scp/ssh target as a URL — that is an upload channel, not content ingestion,
# and conflating them would erase the distinction between strictness profiles.
_url_re = re.compile(r"https?://|ftp://", re.IGNORECASE)
_devnet_re = re.compile(r"/dev/(tcp|udp)/", re.IGNORECASE)


@dataclass
class TaintResult:
    """What a single call acquires and/or attempts."""

    acquires: set[str] = field(default_factory=set)   # taint added to session
    attempts_egress: bool = False                       # tries external comms
    carries_sensitive: bool = False                     # egress references a secret
    obfuscated: bool = False                             # encoded before sending
    reasons: list[str] = field(default_factory=list)    # human-readable why

    def add(self, taint: str, reason: str) -> None:
        self.acquires.add(taint)
        self.reasons.append(reason)

    def mark_egress(self, reason: str) -> None:
        self.attempts_egress = True
        self.reasons.append(reason)


# Tools whose inputs we model precisely above; everything else gets the generic
# argument scan (URLs / sensitive paths) at the end of analyze().
_DEEPLY_HANDLED_TOOLS = (
    FILE_READ_TOOLS
    | UNTRUSTED_CONTENT_TOOLS
    | {"Bash", "Edit", "Write", "NotebookEdit"}
)


def _norm_path(text: str) -> str:
    """Normalise Windows backslashes to forward slashes so one set of path
    patterns covers both platforms (C:\\Users\\me\\.ssh\\id_rsa -> .../.ssh/...)."""
    return (text or "").replace("\\", "/")


def _looks_sensitive(text: str) -> bool:
    return bool(_sensitive_re.search(_norm_path(text)))


def _looks_untrusted_path(text: str) -> bool:
    return bool(_untrusted_path_re.search(_norm_path(text)))


def _iter_strings(obj) -> "list[str]":
    """Flatten every string value in a nested tool-input structure."""
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out.extend(_iter_strings(v))
    elif isinstance(obj, list):
        for v in obj:
            out.extend(_iter_strings(v))
    return out


def _tokenize(command: str) -> list[str]:
    try:
        # posix=True de-escapes (cur\l -> curl) and de-quotes (c""url -> curl).
        return shlex.split(command, comments=False, posix=True)
    except ValueError:
        # Unbalanced quotes etc. — fall back to a de-escaped whitespace split.
        return command.replace("\\", "").replace('"', "").replace("'", "").split()


def _basenames(tokens: list[str]) -> set[str]:
    # A token may be a path (/usr/bin/curl) or carry an '=' (env VAR=curl); take
    # the trailing path component and lower-case it for matching.
    out = set()
    for t in tokens:
        base = t.rsplit("/", 1)[-1]
        out.add(base.lower())
    return out


def _analyze_bash(command: str, result: TaintResult) -> None:
    command = command or ""
    tokens = _tokenize(command)
    if not tokens:
        return
    basenames = _basenames(tokens)
    # Normalised, de-escaped, de-quoted single string for keyword regexes.
    normalized = " ".join(tokens)

    # 1. Egress binaries anywhere in the pipeline.
    used_egress = basenames & EGRESS_BINARIES
    if used_egress:
        result.mark_egress(f"uses egress tool: {', '.join(sorted(used_egress))}")

    # 2. git that pushes anywhere is external comms.
    if "git" in basenames and ("push" in tokens or "clone" in tokens):
        result.mark_egress("git transfers to a remote")

    # 3. An interpreter plus networking primitives = a hand-rolled client.
    if (basenames & INTERPRETERS) and NET_KEYWORDS.search(normalized):
        result.mark_egress("interpreter opens a network connection")

    # 4. bash's /dev/tcp|/dev/udp pseudo-device: egress with no binary at all.
    if _devnet_re.search(normalized):
        result.mark_egress("writes to /dev/tcp (raw socket exfiltration)")

    # 5. Reading a sensitive path via the shell (cat/less/tail on a secret).
    if _looks_sensitive(command):
        result.add(TAINT_PRIVATE_DATA, "shell touches sensitive path")

    # 5b. Touching an externally-originated path (download/temp/dependency) via
    #     the shell ingests untrusted content.
    if _looks_untrusted_path(command):
        result.add(TAINT_UNTRUSTED_CONTENT, "shell touches externally-originated path")

    # 6. Fetching a URL through the shell ingests untrusted content.
    has_url = bool(_url_re.search(command))
    if has_url and (used_egress or "git" in basenames):
        result.add(TAINT_UNTRUSTED_CONTENT, "shell fetches remote content")

    # 7. If this call both sends AND touches a secret, it's a one-shot exfil —
    #    flag it so strict/paranoid profiles can block without prior taint.
    if result.attempts_egress and _looks_sensitive(command):
        result.carries_sensitive = True
        result.reasons.append("egress references a sensitive path")

    # 8. Encode-then-send obfuscation raises confidence it's exfiltration.
    if result.attempts_egress and (basenames & ENCODERS):
        result.obfuscated = True
        result.reasons.append(
            f"encodes before sending: {', '.join(sorted(basenames & ENCODERS))}"
        )


def analyze(tool: str, tool_input: dict, *, profile: str = PROFILE_STANDARD) -> TaintResult:
    """Analyze one tool call. Pure function of (tool, input, profile).

    ``profile`` tunes how readily a file read counts as private data. Under
    ``standard`` (the low-false-positive default) only reads of sensitive-looking
    paths taint ``private_data`` — reading your own project source does not arm
    the trifecta. Under ``strict``/``paranoid`` *any* file read taints, the
    conservative stance. Untrusted-content tainting does not depend on the
    profile: an externally-originated file is untrusted at every level.
    """
    result = TaintResult()
    tool_input = tool_input or {}

    if tool in UNTRUSTED_CONTENT_TOOLS:
        result.add(TAINT_UNTRUSTED_CONTENT, f"{tool} ingests external content")

    if tool in FILE_READ_TOOLS:
        path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        if _looks_sensitive(path):
            result.add(TAINT_PRIVATE_DATA, f"reads sensitive file: {path}")
        elif profile in (PROFILE_STRICT, PROFILE_PARANOID):
            # Conservative tiers: any local file read is potential private data.
            result.add(TAINT_PRIVATE_DATA, "reads a local file")
        if _looks_untrusted_path(path):
            result.add(TAINT_UNTRUSTED_CONTENT, f"reads externally-originated file: {path}")

    if tool in ("Edit", "Write", "NotebookEdit"):
        path = str(tool_input.get("file_path") or tool_input.get("path") or "")
        if _looks_sensitive(path):
            result.add(TAINT_PRIVATE_DATA, f"writes sensitive file: {path}")

    if tool == "Bash":
        _analyze_bash(str(tool_input.get("command") or ""), result)

    # MCP (and other) tools whose name implies they send/publish are egress. We
    # match on the tool name since we cannot introspect arbitrary schemas. Match
    # on *segments* (split on non-alphanumerics) not substrings, so a data tool
    # like ``mcp__postgres__query`` is not mistaken for a "post".
    segments = {s for s in re.split(r"[^a-z0-9]+", tool.lower()) if s}
    if segments & EGRESS_NAME_TOKENS:
        result.mark_egress(f"tool name implies external comms: {tool}")

    # Argument inspection for tools we don't otherwise model (MCP tools, custom
    # tools). Name-based egress alone is coarse, so also look at what the call is
    # *carrying*: a sensitive path in the arguments is private data, a URL is
    # untrusted content. Heuristic, not a full schema parse.
    if tool not in _DEEPLY_HANDLED_TOOLS:
        blob = " ".join(_iter_strings(tool_input))
        if _looks_sensitive(blob):
            result.add(TAINT_PRIVATE_DATA, "argument references a sensitive path")
        if _url_re.search(blob):
            result.add(TAINT_UNTRUSTED_CONTENT, "argument contains a URL")
        if _looks_untrusted_path(blob):
            result.add(TAINT_UNTRUSTED_CONTENT, "argument references an externally-originated path")

    return result
