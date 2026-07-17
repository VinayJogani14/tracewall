"""Render a recorded session — to the terminal and to a self-contained HTML file.

The HTML export is deliberately dependency-free (inline CSS, no JS build) so a
session can be shared as a single file, the way the popular Claude Code session
players are — but here every call is annotated with its taint and policy verdict.
"""

from __future__ import annotations

import html
import json

from .schema import EV_SESSION_START, EV_TOOL_CALL, EV_TOOL_RESULT

_C = {
    "allow": "\033[32m",   # green
    "warn": "\033[33m",    # yellow
    "deny": "\033[31m",    # red
    "dim": "\033[2m",
    "bold": "\033[1m",
    "reset": "\033[0m",
    "cyan": "\033[36m",
}


def _short(obj, n: int = 90) -> str:
    s = json.dumps(obj, default=str) if not isinstance(obj, str) else obj
    s = s.replace("\n", " ")
    return s if len(s) <= n else s[: n - 1] + "…"


def render_terminal(session_id: str, events: list[dict], color: bool = True) -> str:
    def c(key: str) -> str:
        return _C[key] if color else ""

    lines = [f"{c('bold')}session {session_id}{c('reset')}"]
    taint: set[str] = set()
    for ev in events:
        kind = ev.get("event")
        if kind == EV_SESSION_START:
            lines.append(f"{c('dim')}started {ev.get('ts')}  cwd={ev.get('cwd')}{c('reset')}")
        elif kind == EV_TOOL_CALL:
            taint.update(ev.get("acquired") or [])
            decision = ev.get("decision", "allow")
            marker = {"allow": "✓", "warn": "⚠", "deny": "✗"}.get(decision, "?")
            col = c(decision if decision in _C else "reset")
            tag = f"{col}{marker} {decision.upper():5}{c('reset')}"
            tool = ev.get("tool", "?")
            inp = _short(ev.get("input", {}))
            lines.append(f"  {tag} {c('cyan')}{tool}{c('reset')} {inp}")
            if ev.get("trifecta"):
                lines.append(f"        {c('deny')}↳ LETHAL TRIFECTA: {ev.get('reason')}{c('reset')}")
            elif decision != "allow":
                lines.append(f"        {c('dim')}↳ {ev.get('reason')}{c('reset')}")
            if taint:
                lines.append(f"        {c('dim')}taint: {', '.join(sorted(taint))}{c('reset')}")
        elif kind == EV_TOOL_RESULT:
            lines.append(f"  {c('dim')}  └ result: {_short(ev.get('result'), 70)}{c('reset')}")
    if not any(e.get("event") == EV_TOOL_CALL for e in events):
        lines.append(f"  {c('dim')}(no tool calls recorded){c('reset')}")
    return "\n".join(lines)


_HTML_HEAD = """<!doctype html><html><head><meta charset="utf-8">
<title>tracewall · {sid}</title><style>
body{{font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace;background:#0d1117;color:#c9d1d9;margin:0;padding:2rem}}
h1{{font-size:1.1rem;color:#e6edf3}} .meta{{color:#8b949e;margin-bottom:1.5rem}}
.call{{border-left:3px solid #30363d;padding:.4rem .8rem;margin:.3rem 0}}
.allow{{border-color:#238636}} .warn{{border-color:#d29922}} .deny{{border-color:#da3633;background:#2d1516}}
.badge{{display:inline-block;padding:0 .5rem;border-radius:4px;font-weight:700;font-size:.75rem}}
.b-allow{{background:#238636;color:#fff}} .b-warn{{background:#d29922;color:#000}} .b-deny{{background:#da3633;color:#fff}}
.tool{{color:#58a6ff;font-weight:700}} .inp{{color:#8b949e;word-break:break-all}}
.taint{{color:#d29922;font-size:.8rem}} .reason{{color:#ff7b72;font-size:.85rem;margin-top:.2rem}}
</style></head><body><h1>🛡 tracewall · {sid}</h1>"""


def render_html(session_id: str, events: list[dict]) -> str:
    parts = [_HTML_HEAD.format(sid=html.escape(session_id))]
    start = next((e for e in events if e.get("event") == EV_SESSION_START), {})
    n_calls = sum(1 for e in events if e.get("event") == EV_TOOL_CALL)
    n_deny = sum(1 for e in events if e.get("decision") == "deny")
    n_warn = sum(1 for e in events if e.get("decision") == "warn")
    parts.append(
        f'<div class="meta">started {html.escape(str(start.get("ts")))} · '
        f'cwd {html.escape(str(start.get("cwd")))} · {n_calls} calls · '
        f'{n_deny} blocked · {n_warn} warnings</div>'
    )
    taint: set[str] = set()
    for ev in events:
        if ev.get("event") != EV_TOOL_CALL:
            continue
        taint.update(ev.get("acquired") or [])
        d = ev.get("decision", "allow")
        parts.append(f'<div class="call {html.escape(d)}">')
        parts.append(f'<span class="badge b-{html.escape(d)}">{html.escape(d.upper())}</span> ')
        parts.append(f'<span class="tool">{html.escape(str(ev.get("tool")))}</span> ')
        parts.append(f'<span class="inp">{html.escape(_short(ev.get("input", {}), 200))}</span>')
        if d != "allow":
            parts.append(f'<div class="reason">↳ {html.escape(str(ev.get("reason")))}</div>')
        if taint:
            parts.append(f'<div class="taint">taint: {html.escape(", ".join(sorted(taint)))}</div>')
        parts.append("</div>")
    parts.append("</body></html>")
    return "".join(parts)
