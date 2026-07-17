"""The hook must never break the user's agent. A bug inside tracewall fails OPEN
(emits an allow decision), and always prints valid JSON, never a traceback."""

import io
import json

import pytest

from tracewall import cli, recorder


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("TRACEWALL_HOME", str(tmp_path))
    yield


def _feed(monkeypatch, payload):
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(payload)))


def _decision(capsys):
    out = capsys.readouterr().out.strip().splitlines()
    return json.loads(out[-1])["hookSpecificOutput"]["permissionDecision"]


def test_normal_call_emits_valid_decision(monkeypatch, capsys):
    _feed(monkeypatch, {"hook_event_name": "PreToolUse", "session_id": "h1",
                        "tool_name": "Bash", "tool_input": {"command": "ls -la"}})
    assert cli._cmd_hook(None) == 0
    assert _decision(capsys) == "allow"


def test_hook_fails_open_on_internal_error(monkeypatch, capsys):
    _feed(monkeypatch, {"hook_event_name": "PreToolUse", "session_id": "h2",
                        "tool_name": "Bash", "tool_input": {"command": "ls"}})

    def boom(**kwargs):
        raise RuntimeError("simulated tracewall bug")

    monkeypatch.setattr(recorder, "handle_tool_call", boom)
    # Must not raise, must return 0, must still emit an allow decision.
    assert cli._cmd_hook(None) == 0
    assert _decision(capsys) == "allow"


def test_hook_handles_empty_stdin(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert cli._cmd_hook(None) == 0
