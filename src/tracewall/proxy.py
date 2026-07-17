"""Local egress proxy: enforcement at the socket, not the string.

The hook layer (taint + policy) decides *before* a tool runs, by reading the
command. That is fast and needs no network setup, but its recognition of egress
is necessarily heuristic. This module is the second, independent layer: a
forward proxy the agent's HTTP(S) clients route through, so a connection is
judged by *where it is actually going*, regardless of how the command that
opened it was written. An attacker can obfuscate ``curl`` a hundred ways; they
cannot obfuscate the TCP destination.

Run it, point the agent at it, and in ``paranoid`` profile only allowlisted
hosts are reachable — deny-by-default networking that no shell trick evades:

    tracewall proxy --port 8899
    HTTPS_PROXY=http://127.0.0.1:8899 HTTP_PROXY=http://127.0.0.1:8899 <run agent>

Honest scope
------------
This catches HTTP and HTTPS clients that honour the ``*_PROXY`` environment
variables (curl, wget, httpie, requests, node, most SDKs). It does **not** by
itself stop raw-socket channels that ignore the proxy — ``nc``, bash
``/dev/tcp``, or DNS-based exfiltration. Those are caught by the hook layer's
pattern detection instead; the two layers are complementary, and neither is
claimed to be a complete network jail. Full OS-level egress lockdown (pf /
nftables) is out of scope for a zero-dependency, no-root local tool.
"""

from __future__ import annotations

import os
import select
import socket
import subprocess
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import config, session
from .schema import PROFILE_PARANOID


def host_allowed(host: str, allowlist: list[str]) -> bool:
    """A host is allowed if it equals or is a subdomain of an allowlist entry.
    Loopback is always allowed so local dev servers keep working."""
    h = (host or "").lower().strip(".")
    if h in ("localhost", "127.0.0.1", "::1", "0.0.0.0"):
        return True
    for entry in allowlist or []:
        e = str(entry).lower().strip(".")
        if not e:
            continue
        if h == e or h.endswith("." + e):
            return True
    return False


@dataclass
class ProxyDecision:
    allow: bool
    reason: str


def proxy_decision(host: str, *, allowlist: list[str], armed: bool, profile: str) -> ProxyDecision:
    """Pure decision for one outbound connection. No I/O — unit-testable.

    * loopback / allowlisted hosts: always allowed.
    * paranoid profile: deny-by-default — everything not allowlisted is blocked.
    * otherwise: block only while the session is 'armed' (holds private data +
      untrusted content), i.e. the live lethal-trifecta window.
    """
    if host_allowed(host, allowlist):
        return ProxyDecision(True, "host is loopback or allowlisted")
    if profile == PROFILE_PARANOID:
        return ProxyDecision(False, "paranoid profile: only allowlisted hosts are reachable")
    if armed:
        return ProxyDecision(False, "session holds private data + untrusted content (trifecta window)")
    return ProxyDecision(True, "session not armed; host permitted")


def _split_host_port(authority: str, default_port: int) -> tuple[str, int]:
    if authority.startswith("[") and "]" in authority:  # IPv6 literal
        host, _, rest = authority[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") and rest[1:].isdigit() else default_port
        return host, port
    host, _, port_s = authority.partition(":")
    return host, int(port_s) if port_s.isdigit() else default_port


def _current_gate() -> tuple[bool, list[str], str]:
    cfg = config.Config.load()
    gate = session.read_gate()
    allowlist = list(cfg.egress_allowlist) + list(gate.get("allowlist", []))
    return bool(gate.get("armed", False)), allowlist, cfg.profile


def _log_egress(host: str, port: int, decision: ProxyDecision) -> None:
    session.append("proxy", {
        "event": "egress",
        "host": host,
        "port": port,
        "decision": "allow" if decision.allow else "deny",
        "reason": decision.reason,
    })


class EgressProxyHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # silence default stderr spam
        return

    def _judge(self, host: str, port: int) -> ProxyDecision:
        armed, allowlist, profile = _current_gate()
        decision = proxy_decision(host, allowlist=allowlist, armed=armed, profile=profile)
        _log_egress(host, port, decision)
        return decision

    def _deny(self, decision: ProxyDecision) -> None:
        body = f"tracewall blocked this egress: {decision.reason}\n".encode()
        self.send_response(403)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_CONNECT(self):  # HTTPS tunnelling
        host, port = _split_host_port(self.path, 443)
        decision = self._judge(host, port)
        if not decision.allow:
            self._deny(decision)
            return
        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError as exc:
            self.send_error(502, f"upstream connect failed: {exc}")
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        self._tunnel(self.connection, upstream)

    def _forward_http(self):  # plain HTTP with an absolute-form request URI
        if "://" not in self.path:
            self.send_error(400, "proxy expects absolute-form request URI")
            return
        scheme, _, rest = self.path.partition("://")
        authority, _, path = rest.partition("/")
        host, port = _split_host_port(authority, 80)
        decision = self._judge(host, port)
        if not decision.allow:
            self._deny(decision)
            return
        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError as exc:
            self.send_error(502, f"upstream connect failed: {exc}")
            return
        body_len = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(body_len) if body_len else b""
        req = f"{self.command} /{path} HTTP/1.1\r\n".encode()
        for key, val in self.headers.items():
            if key.lower() in ("proxy-connection",):
                continue
            req += f"{key}: {val}\r\n".encode()
        req += b"\r\n" + body
        upstream.sendall(req)
        self._tunnel(self.connection, upstream)

    # BaseHTTPRequestHandler dispatches each verb to a do_<VERB>; route them all
    # through the one forwarder.
    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = do_PATCH = do_OPTIONS = _forward_http

    @staticmethod
    def _tunnel(client: socket.socket, upstream: socket.socket) -> None:
        """Relay bytes both ways until either side closes."""
        socks = [client, upstream]
        try:
            while True:
                readable, _, errored = select.select(socks, [], socks, 30)
                if errored or not readable:
                    break
                for s in readable:
                    other = upstream if s is client else client
                    data = s.recv(65536)
                    if not data:
                        return
                    other.sendall(data)
        except OSError:
            return
        finally:
            for s in (client, upstream):
                try:
                    s.close()
                except OSError:
                    pass


def run_with_agent(agent_cmd: list[str], port: int = 8899, host: str = "127.0.0.1") -> int:
    """Start the egress proxy and launch an agent with HTTP(S)_PROXY pre-wired to
    it, so the strongest layer is reachable with one command:

        tracewall run -- claude

    The proxy runs for the agent's lifetime and is torn down when it exits. Port 0
    picks a free port (used by tests)."""
    if not agent_cmd:
        print("usage: tracewall run -- <agent command>", file=__import__("sys").stderr)
        return 2

    server = ThreadingHTTPServer((host, port), EgressProxyHandler)
    actual_port = server.server_address[1]
    proxy_url = f"http://{host}:{actual_port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    env = dict(os.environ)
    for key in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        env[key] = proxy_url

    print(f"tracewall egress proxy on {proxy_url}; launching: {' '.join(agent_cmd)}")
    try:
        return subprocess.run(agent_cmd, env=env).returncode
    except FileNotFoundError:
        print(f"command not found: {agent_cmd[0]}", file=__import__("sys").stderr)
        return 127
    except KeyboardInterrupt:
        return 130
    finally:
        server.shutdown()


def run(port: int = 8899, host: str = "127.0.0.1") -> None:
    server = ThreadingHTTPServer((host, port), EgressProxyHandler)
    armed, allowlist, profile = _current_gate()
    print(f"tracewall egress proxy on http://{host}:{port}  (profile={profile})")
    print("point your agent at it:")
    print(f'  export HTTPS_PROXY=http://{host}:{port} HTTP_PROXY=http://{host}:{port}')
    print("Ctrl-C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nstopping proxy.")
    finally:
        server.shutdown()
