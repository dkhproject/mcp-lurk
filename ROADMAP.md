# Roadmap

Where mcp-lurk is, what might come next, and what it deliberately
will not become. No dates: this is a one-person project, and a
roadmap with invented deadlines helps nobody. Items move when
real users hit real problems, so issues and preset requests
genuinely change the order below.

## Now: v0.1.0-beta.1 (built, not yet released)

The first release is a beta: the complete loop for one local stdio MCP
server:

- `watch` mode records `tools/call` traffic to
  `.mcp-lurk/events.jsonl` (metadata only, secrets redacted) and
  flags accesses enforce mode would block.
- `mcp-lurk review` turns that log into `[y/N]` least-privilege
  policy proposals, one at a time, defaulting to No. It never
  proposes broader access than what was observed and never
  proposes allowing a sensitive path.
- `enforce` mode blocks anything outside the approved policy
  before it reaches the server, with JSON-RPC error `-32001`.
  Sensitive paths (`.env`, `.ssh/`, `*.pem`, …) are hard-denied
  first, and anything unverifiable fails closed.
- One community preset (`presets/filesystem-basic.toml`), an
  agent skill (`skills/mcp-lurk/SKILL.md`), CI on
  Ubuntu/macOS/Windows, and prebuilt binaries per release.

Status and limits are stated plainly in the README. In
particular, Windows support is only as real as the first green
CI run on `windows-latest` plus someone actually running it
there. The beta exists to collect exactly that evidence;
0.1.0 stable follows once CI is green on Ubuntu, macOS, and
Windows and the first beta feedback is in. The CLI and policy
format may still change between the beta and 0.1.0.

## Next candidates (after 0.1.0 stable, order not promised)

These are candidates, not commitments. Each one waits for
evidence that people need it:

- **More presets.** Git, SQLite, GitHub, and PostgreSQL servers
  are drafted as good-first-issues. A preset only lands after
  its tool and argument names are verified against the server's
  own docs or a real `tools/list`, and after someone has run it
  against the real server. Preset requests for other servers
  are welcome as issues.
- **A policy/config checker.** A small free tool that looks at
  an MCP client config and reports which servers run unwrapped
  and which paths look over-broad, before you install anything.
  If built, it runs entirely in the browser: configs contain
  tokens, and a server that receives them would be a liability.
  Not promised in the README, and not started.
- **Rougher edges from real setups.** Whatever the first users
  break: client config quirks, path shapes the extractor
  misses, review prompts that confuse people. Fixes here
  outrank new features.
- **Windows hardening.** Real-world Windows use will find path
  and process-lifecycle cases that unit tests with
  Windows-style strings cannot.

## Deliberately not planned

Saying no in public, so nobody waits for these:

- **No OS sandboxing.** mcp-lurk is a policy-level stdio proxy,
  not containment. It will not grow seccomp/Seatbelt/Landlock
  modes; pair it with a real sandbox for untrusted servers.
- **No HTTP/SSE transports.** Stdio only. Remote servers are a
  different trust problem with different tools.
- **No GUI, TUI, or web dashboard.** The terminal loop is the
  product.
- **No telemetry, accounts, or cloud sync.** The binary makes
  no network calls. That is a feature, and it stays.
- **No auto-approval.** Review defaults to No, there is no
  "yes to all", and no agent gets to approve rules for you.
  Convenience that removes the human decision removes the
  point.

## How to influence this

Open an issue describing your setup and where the loop broke,
request a preset for a server you run, or send a preset PR
(see [CONTRIBUTING.md](CONTRIBUTING.md)). Security reports go
through [SECURITY.md](SECURITY.md), not public issues.
