# Security policy

mcp-lurk is a security tool, so reports about ways around it
matter more than most bug reports. Please do not start with a
public issue.

## Reporting a vulnerability

Please report privately through GitHub: on the repository page, use
**Security → Report a vulnerability** (GitHub private vulnerability
reporting), which opens a private security advisory visible only to
the maintainers. There is no security email address; please do not
send reports to personal addresses guessed from commit history.

Include, if you can:

- mcp-lurk version (`mcp-lurk --version`) and platform,
- the mode involved (watch / review / enforce) and a minimal
  `policy.toml` if relevant,
- a minimal reproduction: the `tools/call` JSON-RPC line(s) and what
  the child server received (or what landed in `events.jsonl`),
- what you expected to happen instead.

You should get an acknowledgement once a maintainer sees the advisory.
This is a one-person, pre-1.0 project, so there is no formal
SLA. Fixes for confirmed enforce bypasses come first. Please give a
reasonable window to fix before public disclosure.

## Supported versions

Pre-1.0: only the latest release (starting with the
0.1.0-beta.1 beta, once published) receives
security fixes. There are no backports to older 0.x versions.

## What counts as a vulnerability

In scope, because these break the guarantees in SPEC.md:

- **Enforce bypass:** a `tools/call` that enforce mode forwards even
  though the policy should deny it — e.g. reaching a `sensitive_deny`
  path via traversal, symlinks, case tricks, encoding, duplicate JSON
  keys, argument-name tricks, or framing tricks; or a malformed line
  that reaches the child in enforce mode.
- **Secret leakage into the log:** raw file contents, credentials, or
  other secret-like argument values persisted in `events.jsonl`
  despite redaction.
- **stdout pollution:** any non-JSON-RPC bytes mcp-lurk writes to
  stdout while proxying (diagnostics belong on stderr).
- **Review over-allow:** `review` proposing or writing broader access
  than observed, proposing a sensitive path, defaulting a prompt to
  Yes, overwriting an existing policy without confirmation/backup, or
  mixing rules across servers.
- Crashes/hangs on hostile input that take the proxy (and therefore
  the guard) down, or zombie child processes left behind.

Out of scope, because these are known, documented limitations
(README "Scope and limitations", SPEC.md §3–4.3). Hardening
ideas are still welcome as regular issues:

- mcp-lurk is not an OS sandbox: a malicious or compromised MCP
  server process itself is not contained.
- Free-text arguments (`content`, `query`, …) are exempt from the
  unrecognized-path scan; a server interpreting them as paths/queries
  with side effects is beyond proxy visibility.
- HTTP/SSE transports (not implemented).
- Policies a user explicitly weakened (`default_action = "allow"`,
  hand-edited broad allows, tool-only allows they approved in review).
