# Security Policy

tracewall is a security tool, so a flaw in it can give users a false sense of
safety — the worst failure mode. We take reports seriously.

## Reporting a vulnerability

For anything that would put current users at risk if disclosed publicly — a
firewall bypass that silently exfiltrates data, a redaction gap that writes real
secrets to disk, or a way to disable enforcement without the user knowing —
please report it privately:

- Use GitHub's **[Report a vulnerability](https://github.com/VinayJogani14/tracewall/security/advisories/new)**
  (Security → Advisories), **or**
- email the maintainer at the address on the GitHub profile.

Please include the version, your platform, and a minimal reproduction. We aim to
acknowledge within a few days and to ship a fix (and a regression test) before
any public disclosure.

Ordinary bypasses that are not yet exploitable in the wild are fine to file as
public issues — see [CONTRIBUTING.md](CONTRIBUTING.md); they become tests.

## Scope and honest limits

tracewall is defense-in-depth, not a guarantee. Known, documented boundaries
(not vulnerabilities):

- The **hook layer** recognises egress heuristically; the **proxy layer** only
  governs HTTP(S) clients that honour `*_PROXY`. Raw-socket channels (`nc`, bash
  `/dev/tcp`), DNS exfiltration, and clients that ignore the proxy are caught by
  pattern detection only, and tracewall is not a complete network jail. Full
  OS-level egress lockdown (pf/nftables) is out of scope for a zero-dependency,
  no-root tool.
- Detection is conservative by design and will have false positives at the
  `strict` and `paranoid` profiles.

If you find a gap in a boundary we *do* claim to enforce, that's a vulnerability
— please report it.

## Supported versions

The latest released version on PyPI receives fixes. tracewall is pre-1.0;
upgrade to the newest version before reporting.
