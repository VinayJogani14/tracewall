"""Configuration and on-disk layout for tracewall.

Everything lives under ~/.tracewall (override with TRACEWALL_HOME):

    ~/.tracewall/
        config.json          # mode + custom rules
        sessions/<id>.jsonl  # append-only event logs

Config is intentionally tiny and JSON so it needs no third-party parser.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from .schema import MODE_AUDIT, PROFILE_STANDARD

DEFAULT_CONFIG = {
    # audit = never block (zero friction, v0.1 default). enforce = block denials.
    "mode": MODE_AUDIT,
    # strictness level: standard | strict | paranoid. See schema PROFILE_*.
    "profile": PROFILE_STANDARD,
    # capture file contents / response bodies as content-addressed blobs so
    # sessions can be diffed and (later) re-executed. Scrubbed like the log.
    "capture": True,
    # extra deny rules, appended to the built-ins. See policy.Rule.
    "rules": [],
    # domains an agent may always reach even when tainted (egress allowlist).
    "egress_allowlist": [],
    # redact these substrings from recorded inputs (never store real secrets).
    "redact": ["password", "api_key", "apikey", "secret", "token", "authorization"],
}


def home() -> Path:
    root = os.environ.get("TRACEWALL_HOME")
    return Path(root).expanduser() if root else Path.home() / ".tracewall"


def sessions_dir() -> Path:
    d = home() / "sessions"
    d.mkdir(parents=True, exist_ok=True)
    return d


def config_path() -> Path:
    return home() / "config.json"


def gate_path() -> Path:
    """State the hook writes and the (separate) proxy process reads: whether the
    active session is 'armed' (holds private + untrusted data), so the network
    layer can deny egress during the dangerous window even for a tool we didn't
    hook. Kept tiny and separate from config so writing it is cheap per-call."""
    return home() / "gate.json"


def blobs_dir() -> Path:
    """Content-addressed store for captured file contents and tool responses."""
    d = home() / "blobs"
    d.mkdir(parents=True, exist_ok=True)
    return d


@dataclass
class Config:
    mode: str = MODE_AUDIT
    profile: str = PROFILE_STANDARD
    capture: bool = True
    rules: list[dict] = field(default_factory=list)
    egress_allowlist: list[str] = field(default_factory=list)
    redact: list[str] = field(default_factory=lambda: list(DEFAULT_CONFIG["redact"]))

    @classmethod
    def load(cls) -> "Config":
        path = config_path()
        if not path.exists():
            return cls()
        try:
            data = json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return cls()
        merged = {**DEFAULT_CONFIG, **data}
        return cls(
            mode=merged["mode"],
            profile=merged.get("profile", PROFILE_STANDARD),
            capture=merged.get("capture", True),
            rules=merged.get("rules", []),
            egress_allowlist=merged.get("egress_allowlist", []),
            redact=merged.get("redact", DEFAULT_CONFIG["redact"]),
        )

    def save(self) -> Path:
        path = config_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(
            {
                "mode": self.mode,
                "profile": self.profile,
                "capture": self.capture,
                "rules": self.rules,
                "egress_allowlist": self.egress_allowlist,
                "redact": self.redact,
            },
            indent=2,
        ))
        return path
