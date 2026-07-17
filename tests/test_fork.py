"""v0.4 diff & fork: re-run a recorded session under a substituted policy, compare
two runs, and reconstruct the recorded file environment."""

import pytest

from tracewall import capture, recorder, session
from tracewall.cli import _diff_sessions
from tracewall.config import Config
from tracewall.schema import (
    EV_TOOL_CALL,
    MODE_ENFORCE,
    PROFILE_PARANOID,
    PROFILE_STANDARD,
)


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("TRACEWALL_HOME", str(tmp_path / "tw"))
    yield


def _calls(sid):
    return [e for e in session.read_events(sid) if e.get("event") == EV_TOOL_CALL]


def test_fork_under_stricter_policy_changes_verdicts():
    # Original run under standard: a git push after reading a secret is allowed
    # (no untrusted content, so no full trifecta).
    cfg = Config()
    cfg.mode = MODE_ENFORCE
    cfg.profile = PROFILE_STANDARD
    recorder.handle_tool_call(cfg=cfg, session_id="orig", tool="Read",
                              tool_input={"file_path": "/home/me/.ssh/id_rsa"}, cwd="/p")
    recorder.handle_tool_call(cfg=cfg, session_id="orig", tool="Bash",
                              tool_input={"command": "git push origin main"}, cwd="/p")
    assert _calls("orig")[-1]["decision"] == "allow"

    # Fork under paranoid: the same push is now denied.
    fork_cfg = Config()
    fork_cfg.mode = MODE_ENFORCE
    fork_cfg.profile = PROFILE_PARANOID
    recorder.fork_session("orig", "forked", fork_cfg)
    assert _calls("forked")[-1]["decision"] == "deny"


def test_diff_sessions_reports_differences(capsys):
    cfg = Config(); cfg.mode = MODE_ENFORCE; cfg.profile = PROFILE_STANDARD
    recorder.handle_tool_call(cfg=cfg, session_id="a", tool="Read",
                              tool_input={"file_path": "/home/me/.ssh/id_rsa"}, cwd="/p")
    recorder.handle_tool_call(cfg=cfg, session_id="a", tool="Bash",
                              tool_input={"command": "git push"}, cwd="/p")
    fork_cfg = Config(); fork_cfg.mode = MODE_ENFORCE; fork_cfg.profile = PROFILE_PARANOID
    recorder.fork_session("a", "b", fork_cfg)

    _diff_sessions("a", "b")
    out = capsys.readouterr().out
    assert "differ" in out
    assert "1 call(s) differ" in out


def test_restore_reconstructs_write_preimage(tmp_path):
    cfg = Config(); cfg.mode = MODE_ENFORCE
    target = tmp_path / "app.py"
    target.write_text("version 1\n")
    recorder.handle_tool_call(cfg=cfg, session_id="s", tool="Write",
                              tool_input={"file_path": str(target), "content": "version 2\n"},
                              cwd=str(tmp_path))

    dest = tmp_path / "sandbox"
    restored = capture.restore("s", str(dest))
    assert restored, "expected at least one restored file"
    reconstructed = dest / str(target).lstrip("/")
    assert reconstructed.read_text() == "version 1\n"


def test_restore_reconstructs_read_content(tmp_path):
    cfg = Config(); cfg.mode = MODE_ENFORCE
    recorder.handle_tool_call(cfg=cfg, session_id="s2", tool="Read",
                              tool_input={"file_path": "/tmp/note.txt"}, cwd="/p")
    recorder.handle_tool_result(cfg=cfg, session_id="s2", tool="Read",
                                tool_response="the file the agent read",
                                tool_input={"file_path": "/tmp/note.txt"})
    dest = tmp_path / "sandbox2"
    capture.restore("s2", str(dest))
    assert (dest / "tmp/note.txt").read_text() == "the file the agent read"
