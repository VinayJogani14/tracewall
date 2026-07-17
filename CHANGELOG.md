# Changelog

All notable changes to tracewall are documented here. This project adheres to
[Semantic Versioning](https://semver.org/).

## [0.4.4] — 2026-07-17

Reliability: never let a bug in the firewall break the agent.

### Fixed
- **The hook now fails open.** If anything inside tracewall raises while
  deciding a call, the hook emits an `allow` decision (and logs the error to
  stderr) instead of crashing — a security tool that bricks the user's workflow
  gets uninstalled. It never prints a traceback to stdout, which would corrupt
  the JSON the harness parses.

### Changed
- CI now runs on **Windows and macOS** (not just Linux), validating the
  cross-platform path detection added in 0.4.3.

## [0.4.3] — 2026-07-17

Cross-platform, reachability, and housekeeping (final pre-launch pass).

### Added
- **`tracewall run -- <cmd>`** — launches an agent with the egress proxy started
  and `HTTP(S)_PROXY` pre-wired, so socket-level enforcement is one command
  instead of manual env setup.
- **`tracewall prune`** (`--days` / `--keep` / `--no-blobs`) — deletes old
  sessions and garbage-collects orphaned blobs, so storage doesn't grow forever.
- **Known limitations** section in the README, stated plainly.

### Fixed
- **Windows path detection.** Paths are normalised (backslashes → forward
  slashes) before matching, so `C:\Users\me\.ssh\id_rsa`, `.aws\credentials`,
  Downloads, and `AppData\Local\Temp` are detected. Added Windows credential/hive
  and temp locations.
- **Concurrent-session gate.** The egress gate now tracks state per session with
  atomic writes and a TTL; the proxy arms if *any* live session is armed, so
  concurrent agents no longer clobber each other or leave the gate stuck.

### Changed
- Hook hot path (`tracewall hook`) trimmed to lean imports. A persistent daemon
  to remove per-call interpreter startup is deliberately deferred (new failure
  surface not worth adding pre-1.0).

## [0.4.2] — 2026-07-17

Robustness and adoption polish (pre-launch).

### Added
- **`tracewall doctor`** — diagnoses the install: package importable, `tracewall`
  on PATH, hook wired for PreToolUse/PostToolUse, config valid, storage writable.
  Answers "is it even running?" in one command.
- **MCP/generic argument inspection** — for tools we don't model precisely (MCP,
  custom), arguments are now scanned for URLs (untrusted) and sensitive /
  external-origin paths (private), not just the tool name. Scope documented in
  the README.
- A **real sample session** in the README (`examples/sample-session.jsonl`)
  showing normal work flowing through untouched and only the exfil blocked.

### Fixed
- **Hook resolves regardless of PATH.** `tracewall install` now writes the hook
  as `<absolute python> -m tracewall hook` instead of a bare `tracewall`, so it
  runs even when the console script isn't on Claude Code's PATH (venv/pipx/
  Framework installs). Idempotency now matches either form.

## [0.4.1] — 2026-07-17

Detection accuracy: close a real bypass and cut default false positives.

### Fixed
- **Trifecta-via-file-read bypass.** Reading a file from an external-origin
  location (downloads, temp dirs, `node_modules`/dependencies, caches) now taints
  `untrusted_content`. Previously the trifecta could be completed by ingesting
  injected content through a file read instead of `WebFetch`, and go undetected.

### Changed
- **`private_data` tainting is now profile-aware.** Under `standard` (default)
  only reads of sensitive paths taint `private_data`; reading ordinary project
  files no longer arms the trifecta, sharply cutting false positives that would
  otherwise push users to disable enforcement. `strict`/`paranoid` keep the
  conservative "any file read is private" behaviour.

## [0.4.0] — 2026-07-17

Diff & fork. Re-run a recorded session under a different policy and compare.

### Added
- **`tracewall fork <id>`** — re-execute a recorded session's decisions under a
  substituted policy (`--profile` / `--mode`) into a new session, with no live
  tool runs. The deterministic half of "fork with a substitution"; substituting
  the model/prompt requires re-running the agent (harness integration, future).
- **`tracewall diff <a> <b>`** — compare two runs call-by-call, showing which
  verdicts changed (e.g. original vs. a stricter fork). One-argument `diff` still
  shows file changes within a session.
- **`tracewall restore <id> <dir>`** — reconstruct a session's recorded file
  environment (read contents + write pre-images) into a sandbox directory; the
  foundation for true sandboxed re-execution.

## [0.3.0] — 2026-07-17

More harnesses. One policy for every agent you run.

### Added
- **Generic MCP proxy** (`tracewall mcp-proxy -- <server cmd>`) — wraps any
  upstream MCP server and runs every `tools/call` through the same taint + policy
  engine, denying blocked calls with a JSON-RPC error. Works with any
  MCP-speaking agent (Codex, OpenClaw, Cursor, custom) — the cross-vendor seam,
  with zero harness-specific integration.
- **Harness-agnostic hook parser** — `tracewall hook` now accepts the common
  payload aliases (`tool`/`name`, `input`/`arguments`, `event`, …) so it serves
  non-Claude harnesses too, not just Claude Code's exact schema.

## [0.2.0] — 2026-07-17

Production hardening plus the two enforcement/replay layers from the roadmap: a
socket-level egress proxy and environment capture.

### Added — enforcement & replay
- **Local egress proxy** (`tracewall proxy`) — a forward proxy the agent's
  HTTP(S) clients route through, judging connections by their actual TCP
  destination rather than the command text. In `paranoid` profile it is
  deny-by-default (only allowlisted hosts reachable); otherwise it blocks
  non-allowlisted egress during the live trifecta window. Complements, does not
  replace, the hook's pattern detection; scope and limits documented in the
  module and README.
- **Environment capture** — a content-addressed blob store snapshots file
  pre/post images and response bodies (scrubbed, deduped) so a session can be
  diffed and, later, re-executed. New `tracewall diff <id>` reconstructs the
  file changes an agent made. Toggle with `capture` in config.

### Added — hardening
- **Strictness profiles** (`standard` / `strict` / `paranoid`) selectable with
  `tracewall profile <level>`. `standard` (default) blocks only the full lethal
  trifecta; `strict` also blocks one-shot secret uploads and private-data egress
  after untrusted exposure; `paranoid` blocks any egress once private data is
  read.
- **Adversarial attack corpus** (`tests/test_attacks.py`) — 25+ exfiltration
  bypasses asserted blocked on every commit.
- **Value-level secret redaction** — PEM key bodies, AWS/GitHub/Slack/OpenAI
  tokens, JWTs, and bearer headers are scrubbed from recorded strings (not just
  secret-named keys), and oversized strings are truncated, so shared sessions
  cannot leak credentials.

### Changed
- **Hardened egress detection** in `taint.py`: shell-escape/quote normalisation
  (`cur\l`, `c""url`), interpreter network clients (python/perl/ruby/node/php),
  bash `/dev/tcp` raw sockets, DNS tools (`dig`/`nslookup`/`host`), and
  encode-then-send pipelines. MCP tool-name matching now uses name segments so
  data tools like `mcp__postgres__query` are not misread as a "post".
- A single call that both reads a secret and sends it is flagged as carrying
  sensitive data, enabling one-shot-exfil blocking under strict/paranoid.

### Fixed
- URL detection no longer treats bare hosts in `scp`/`ssh` targets as content
  ingestion, which had blurred the boundary between profiles.

## [0.1.0]

Initial release: append-only session recorder, lethal-trifecta taint tracking,
deterministic policy engine, Claude Code hook integration, terminal + HTML
viewers, decision-level replay, and `tracewall install`.
