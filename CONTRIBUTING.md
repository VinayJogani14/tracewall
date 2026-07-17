# Contributing to tracewall

Thanks for helping. A firewall is only as honest as the set of attacks it
survives, so the most valuable contribution you can make is **a bypass** — a way
to move data off the machine that tracewall fails to catch. Every confirmed
bypass becomes a permanent regression test.

## Report a bypass (the flagship contribution)

1. Open an issue titled `bypass: <one-line description>`.
2. Include the exact tool call or shell command that should have been flagged as
   egress (or sensitive) but wasn't — or that was blocked but shouldn't have
   been.
3. Say which layer you expected to catch it: the hook (`taint.py` pattern
   detection) or the proxy (socket-level).

We turn it into a case in [`tests/test_attacks.py`](tests/test_attacks.py),
close the hole, and credit you. If you also send the fix, even better — see
below.

> **Security disclosures:** if a bypass is severe enough that public disclosure
> would put current users at risk, follow [SECURITY.md](SECURITY.md) instead of
> opening a public issue.

## Development setup

tracewall has **zero runtime dependencies** and targets Python 3.10+. That
constraint is a hard rule, not an aspiration — see below.

```bash
git clone https://github.com/VinayJogani14/tracewall
cd tracewall
python3 -m pip install -e .        # or just run against the source tree:
PYTHONPATH=src python3 -m pytest -q
```

Run the full suite before every PR:

```bash
PYTHONPATH=src python3 -m pytest -q
```

## Adding or tightening detection

Detection lives in `src/tracewall/taint.py` and is **data, not cleverness** —
patterns a user could extend via config. When you add one:

1. Add the pattern (a binary, an interpreter+keyword, a redirect form, …).
2. Add a case to `tests/test_attacks.py` proving it is now caught.
3. Keep it **conservative**: over-tainting (a false positive that only bites once
   a session already holds private + untrusted data) is acceptable; missing an
   exfiltration is not.

Policy decisions live in `policy.py` and must stay **deterministic** — no ML
classifiers. The whole point is a verdict an attacker cannot jailbreak.

## House rules

- **Zero runtime dependencies.** Standard library only. A PR that adds a
  `dependencies` entry will be declined unless it is genuinely unavoidable and
  discussed first in an issue.
- **Every behavior change ships with a test.** Bug fixes get a regression test;
  features get coverage.
- **Never weaken redaction.** Recorded data is scrubbed before it hits disk
  because sessions get shared. Don't add a code path that writes raw tool input
  or file contents without going through `session._redact` / `capture`.
- Match the surrounding style. No comments that restate the code.

## Pull requests

Keep them focused. In the description, state the problem, the change, and the
evidence it works (test output). Link the issue it closes. That's it.
