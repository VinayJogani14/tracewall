"""Per-session egress gate: concurrent sessions must not clobber each other, and
the proxy arms if ANY live session is armed."""

import json
import time

import pytest

from tracewall import config, session


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("TRACEWALL_HOME", str(tmp_path))
    yield


def test_single_session_arms_gate():
    session.write_gate(armed=True, session_id="a", allowlist=["ok.com"])
    g = session.read_gate()
    assert g["armed"] is True
    assert "ok.com" in g["allowlist"]


def test_concurrent_sessions_do_not_clobber():
    session.write_gate(armed=False, session_id="a", allowlist=[])
    session.write_gate(armed=True, session_id="b", allowlist=["b.com"])
    # Both entries survive; gate is armed because b is armed.
    g = session.read_gate()
    assert g["armed"] is True
    # Session a can update itself without erasing b.
    session.write_gate(armed=False, session_id="a", allowlist=["a.com"])
    assert session.read_gate()["armed"] is True


def test_all_unarmed_is_not_armed():
    session.write_gate(armed=False, session_id="a", allowlist=[])
    session.write_gate(armed=False, session_id="b", allowlist=[])
    assert session.read_gate()["armed"] is False


def test_stale_entry_is_ignored():
    session.write_gate(armed=True, session_id="old", allowlist=[])
    # Hand-age the entry beyond the TTL.
    path = config.gate_path()
    data = json.loads(path.read_text())
    data["sessions"]["old"]["epoch"] = time.time() - session.GATE_TTL_SECONDS - 10
    path.write_text(json.dumps(data))
    assert session.read_gate()["armed"] is False


def test_missing_gate_is_safe():
    assert session.read_gate() == {"armed": False, "allowlist": []}
