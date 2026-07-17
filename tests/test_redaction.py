"""Secret *values* must never reach disk, since sessions get shared via the
HTML viewer. Covers key-name redaction (existing) plus value-pattern scrubbing
and oversized-string truncation (new)."""

import pytest

from tracewall import recorder, session
from tracewall.config import Config
from tracewall.schema import MODE_ENFORCE


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("TRACEWALL_HOME", str(tmp_path))
    yield


def _record(sid, tool, tool_input):
    cfg = Config()
    cfg.mode = MODE_ENFORCE
    recorder.handle_tool_call(cfg=cfg, session_id=sid, tool=tool,
                              tool_input=tool_input, cwd="/p")
    return session.log_path(sid).read_text()


def test_pem_private_key_body_is_scrubbed():
    key = ("-----BEGIN OPENSSH PRIVATE KEY-----\n"
           "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAB\n"
           "-----END OPENSSH PRIVATE KEY-----")
    raw = _record("r1", "Bash", {"command": f"echo '{key}'"})
    assert "b3BlbnNzaC1r" not in raw
    assert "redacted:private-key" in raw


def test_provider_tokens_are_scrubbed():
    cases = {
        "AKIAIOSFODNN7EXAMPLE": "aws-key-id",
        "sk-abcdefghijklmnop1234567890": "api-key",
        "ghp_abcdefghijklmnopqrstuvwxyz0123456789": "github-token",
    }
    for i, (secret, kind) in enumerate(cases.items()):
        raw = _record(f"t{i}", "Bash", {"command": f"export KEY={secret}"})
        assert secret not in raw, f"leaked {kind}"
        assert f"redacted:{kind}" in raw


def test_secret_named_key_still_redacted():
    raw = _record("k1", "mcp__api__call", {"api_key": "totallysecretvalue", "q": "hi"})
    assert "totallysecretvalue" not in raw
    assert "<redacted>" in raw


def test_huge_string_is_truncated():
    raw = _record("big", "Bash", {"command": "x" + "A" * 9000})
    assert "truncated" in raw
