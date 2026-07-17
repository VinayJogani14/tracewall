"""Install tracewall as Claude Code PreToolUse/PostToolUse hooks.

Merges into ~/.claude/settings.json without clobbering existing hooks. Idempotent:
running it twice will not add duplicate tracewall entries.
"""

from __future__ import annotations

import json
from pathlib import Path

from . import config
from .schema import MODE_AUDIT, MODE_ENFORCE

HOOK_COMMAND = "tracewall hook"


def _claude_settings_path() -> Path:
    return Path.home() / ".claude" / "settings.json"


def _load(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return {}


def _has_tracewall(entries: list) -> bool:
    for entry in entries:
        for h in entry.get("hooks", []):
            if h.get("command") == HOOK_COMMAND:
                return True
    return False


def _add_hook(settings: dict, event: str) -> None:
    hooks = settings.setdefault("hooks", {})
    entries = hooks.setdefault(event, [])
    if _has_tracewall(entries):
        return
    entries.append({
        "matcher": "*",
        "hooks": [{"type": "command", "command": HOOK_COMMAND}],
    })


def install_claude_code(enforce: bool = False) -> tuple[Path, str]:
    # Persist the mode into tracewall's own config.
    cfg = config.Config.load()
    cfg.mode = MODE_ENFORCE if enforce else MODE_AUDIT
    cfg.save()

    path = _claude_settings_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    settings = _load(path)
    _add_hook(settings, "PreToolUse")
    _add_hook(settings, "PostToolUse")
    path.write_text(json.dumps(settings, indent=2))
    return path, cfg.mode
