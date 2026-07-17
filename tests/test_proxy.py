"""Egress-proxy decision logic. The socket relay is I/O and left to manual /
integration testing; the security-relevant part is the pure decision, tested
exhaustively here."""

import sys

from tracewall.proxy import host_allowed, proxy_decision, run_with_agent
from tracewall.schema import PROFILE_PARANOID, PROFILE_STANDARD, PROFILE_STRICT


def test_loopback_always_allowed():
    for h in ("localhost", "127.0.0.1", "::1"):
        assert host_allowed(h, []) is True


def test_allowlist_matches_host_and_subdomains():
    allow = ["internal.corp"]
    assert host_allowed("internal.corp", allow) is True
    assert host_allowed("api.internal.corp", allow) is True
    assert host_allowed("notinternal.corp", allow) is False
    assert host_allowed("evil.com", allow) is False


def test_standard_allows_when_not_armed():
    d = proxy_decision("evil.com", allowlist=[], armed=False, profile=PROFILE_STANDARD)
    assert d.allow is True


def test_standard_blocks_when_armed():
    d = proxy_decision("evil.com", allowlist=[], armed=True, profile=PROFILE_STANDARD)
    assert d.allow is False


def test_armed_still_allows_allowlisted_host():
    d = proxy_decision("api.internal.corp", allowlist=["internal.corp"], armed=True, profile=PROFILE_STRICT)
    assert d.allow is True


def test_paranoid_denies_by_default_even_when_not_armed():
    d = proxy_decision("evil.com", allowlist=[], armed=False, profile=PROFILE_PARANOID)
    assert d.allow is False


def test_paranoid_allows_only_allowlisted():
    d = proxy_decision("cdn.example.com", allowlist=["example.com"], armed=False, profile=PROFILE_PARANOID)
    assert d.allow is True


def test_run_with_agent_prewires_proxy_env():
    # The launched process must see HTTP_PROXY pointed at the local proxy. Port 0
    # picks a free port so the test never collides.
    code = ("import os,sys;"
            "sys.exit(0 if os.environ.get('HTTP_PROXY','').startswith('http://127.0.0.1:') "
            "and os.environ.get('HTTPS_PROXY') else 1)")
    rc = run_with_agent([sys.executable, "-c", code], port=0)
    assert rc == 0


def test_run_with_agent_handles_missing_command():
    assert run_with_agent([], port=0) == 2
