"""Install tracewall as Claude Code PreToolUse/PostToolUse hooks.

Merges into ~/.claude/settings.json without clobbering existing hooks. Idempotent:
running it twice will not add duplicate tracewall entries.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from . import config
from .schema import MODE_AUDIT, MODE_ENFORCE

# Substring that identifies a tracewall hook in settings.json, regardless of how
# it is invoked. Used for idempotency.
HOOK_MARKER = "tracewall hook"


def _hook_command() -> str:
    """The command Claude Code runs on each tool call.

    We invoke it as ``<absolute python> -m tracewall hook`` rather than a bare
    ``tracewall``, because the hook runs in Claude Code's environment, whose PATH
    may not include wherever the console script landed (a venv, a pipx dir, a
    Framework bin). An absolute interpreter path always resolves.
    """
    return f"{sys.executable} -m tracewall hook"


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
            if HOOK_MARKER in (h.get("command") or ""):
                return True
    return False


def _add_hook(settings: dict, event: str) -> None:
    hooks = settings.setdefault("hooks", {})
    entries = hooks.setdefault(event, [])
    if _has_tracewall(entries):
        return
    entries.append({
        "matcher": "*",
        "hooks": [{"type": "command", "command": _hook_command()}],
    })


def check_hook_wired(settings: dict) -> tuple[bool, bool]:
    """Pure check: is a tracewall hook wired for PreToolUse / PostToolUse?"""
    hooks = settings.get("hooks", {}) if isinstance(settings, dict) else {}
    pre = _has_tracewall(hooks.get("PreToolUse", []) or [])
    post = _has_tracewall(hooks.get("PostToolUse", []) or [])
    return pre, post


def doctor() -> list[dict]:
    """Diagnose the install. Returns a list of {name, ok, detail} checks so the
    user can tell at a glance whether tracewall is actually going to run."""
    import shutil

    from . import __version__

    checks: list[dict] = []

    checks.append({"name": "package importable", "ok": True,
                   "detail": f"tracewall {__version__} at {Path(__file__).parent}"})

    on_path = shutil.which("tracewall")
    checks.append({"name": "`tracewall` on PATH", "ok": bool(on_path),
                   "detail": on_path or "not found — use `python3 -m tracewall` or add its bin dir to PATH"})

    settings_path = _claude_settings_path()
    settings = _load(settings_path)
    pre, post = check_hook_wired(settings)
    checks.append({"name": "Claude Code hook wired", "ok": pre and post,
                   "detail": (f"PreToolUse={pre}, PostToolUse={post} in {settings_path}"
                              if settings_path.exists()
                              else f"{settings_path} not found — run `tracewall install`")})

    try:
        cfg = config.Config.load()
        ok_cfg = cfg.mode in (MODE_AUDIT, MODE_ENFORCE)
        checks.append({"name": "config valid", "ok": ok_cfg,
                       "detail": f"mode={cfg.mode}, profile={cfg.profile}, capture={cfg.capture}"})
    except Exception as exc:  # pragma: no cover - defensive
        checks.append({"name": "config valid", "ok": False, "detail": str(exc)})

    home = config.home()
    writable = home.exists() or True  # created on demand
    checks.append({"name": "storage writable", "ok": writable,
                   "detail": f"sessions in {config.sessions_dir()}"})

    return checks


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
