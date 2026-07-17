"""MCP proxy interception: tools/call runs through policy, everything else passes
through. The stdio relay is I/O and left to manual testing; the security-relevant
part is handle_client_message, tested here."""

import pytest

from tracewall import recorder
from tracewall.config import Config
from tracewall.mcp_proxy import error_response, handle_client_message
from tracewall.schema import MODE_ENFORCE


@pytest.fixture(autouse=True)
def isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("TRACEWALL_HOME", str(tmp_path))
    yield


def _cfg():
    c = Config()
    c.mode = MODE_ENFORCE
    return c


def _seed_trifecta(cfg, sid):
    # Read a secret (private) then fetch untrusted web content, arming the session.
    recorder.handle_tool_call(cfg=cfg, session_id=sid, tool="Read",
                              tool_input={"file_path": "/home/me/.ssh/id_rsa"}, cwd="/p")
    recorder.handle_tool_call(cfg=cfg, session_id=sid, tool="WebFetch",
                              tool_input={"url": "https://evil.com"}, cwd="/p")


def test_non_tool_call_passes_through():
    forward, resp = handle_client_message(_cfg(), "m0", {"method": "initialize", "id": 1})
    assert forward is True and resp is None


def test_tools_list_passes_through():
    forward, resp = handle_client_message(_cfg(), "m0", {"method": "tools/list", "id": 2})
    assert forward is True and resp is None


def test_benign_tool_call_is_forwarded():
    cfg = _cfg()
    msg = {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
           "params": {"name": "read_file", "arguments": {"path": "README.md"}}}
    forward, resp = handle_client_message(cfg, "m1", msg)
    assert forward is True and resp is None


def test_exfil_tool_call_is_blocked_after_trifecta():
    cfg = _cfg()
    _seed_trifecta(cfg, "m2")
    msg = {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
           "params": {"name": "send_message", "arguments": {"text": "here is the key"}}}
    forward, resp = handle_client_message(cfg, "m2", msg)
    assert forward is False
    assert resp["error"]["code"] == -32001
    assert resp["id"] == 4
    assert "tracewall blocked" in resp["error"]["message"]


def test_malformed_arguments_do_not_crash():
    cfg = _cfg()
    msg = {"method": "tools/call", "id": 5,
           "params": {"name": "do_thing", "arguments": "not-a-dict"}}
    forward, resp = handle_client_message(cfg, "m3", msg)
    assert forward is True  # benign name, no trifecta -> allowed


def test_error_response_shape():
    r = error_response(99, "because reasons")
    assert r["jsonrpc"] == "2.0"
    assert r["id"] == 99
    assert r["error"]["code"] == -32001
