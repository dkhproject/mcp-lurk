<p align="center">
  <img src="assets/banner.png" alt="mcp-lurk — Learn first, lock later. An MCP security proxy that lets src/main.rs and README.md through and blocks .env" width="800">
</p>

# mcp-lurk — an MCP security proxy

[![CI](https://github.com/dkhproject/mcp-lurk/actions/workflows/ci.yml/badge.svg)](https://github.com/dkhproject/mcp-lurk/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Learn first, lock later.**

mcp-lurk is a tiny Rust stdio proxy for MCP security: it watches the
`tools/call` traffic between your AI client (Claude Code, Cursor,
Claude Desktop, or any other stdio MCP client) and a local MCP
server, turns what it observed into `[y/N]` least-privilege policy
proposals you approve one by one, and then enforces exactly that
policy — blocking sensitive paths like `.env`, `.ssh/`, and `*.pem`
before the call ever reaches the server. The rules come from what
the server actually did, not from a policy you guessed up front.

I built this because my filesystem MCP server could read the
`.env` in the project it served, and nothing asked me first. I
could have written least-privilege rules by hand. I never did,
because guessing every path an agent legitimately needs is
miserable work. So mcp-lurk watches first, and the policy comes
from calls that really happened.

> **Status: beta, version 0.1.0-beta.1.** The full watch → review →
> enforce loop works, CI is green on Ubuntu, Windows, and macOS,
> and prebuilt binaries are on the
> [releases page](https://github.com/dkhproject/mcp-lurk/releases).
> A crates.io release is coming separately; until then, use a
> release binary or build from source (below).
>
> Treat it as a beta: bug reports and setup feedback are exactly
> what it is for, the CLI and policy format may still change
> before 0.1.0, and it should not be your only layer of security.
> Behavior is specified in [SPEC.md](SPEC.md); read
> [Scope and limitations](#scope-and-limitations) before trusting
> it with anything sensitive.
>
> ▶ [Watch the 50-second demo](https://github.com/dkhproject/mcp-lurk/releases/download/v0.1.0-beta.1/mcp-lurk-demo.mp4)
> — watch, review, enforce, end to end. The terminal session
> below is a real run against the repo's mock MCP server, not a
> mock-up.

## Try it in 5 minutes (mock server, no MCP client needed)

From a source checkout, build the binary and the mock MCP server the
tests use, then run the whole loop against it. The mock just echoes
`tools/call` requests back, which is enough to see watch record a
`.env` access, review propose a rule, and enforce block the `.env`
read while allowing `src/`:

```bash
cargo build --bins --examples
MCP_LURK="$PWD/target/debug/mcp-lurk"
MOCK="$PWD/target/debug/examples/mock_mcp_server"

DEMO="$(mktemp -d)"; cd "$DEMO"
mkdir src
printf 'fn main() {}\n' > src/main.rs
printf 'SECRET=demo\n' > .env

# 1. Watch: forwards everything, blocks nothing, records each call.
printf '%s\n' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"./src/main.rs"}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"./.env"}}}' \
  | "$MCP_LURK" run --mode watch --name filesystem -- "$MOCK"

# 2. Review: approve the src/ rule with y (everything defaults to No).
"$MCP_LURK" review

# 3. Enforce: same two calls, now judged against the approved policy.
printf '%s\n' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"./src/main.rs"}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"read_file","arguments":{"path":"./.env"}}}' \
  | "$MCP_LURK" run --mode enforce --name filesystem -- "$MOCK"
```

What you should see (real output, mock `echo_raw` fields trimmed;
diagnostics go to stderr, JSON-RPC stays on stdout):

- Watch forwards both calls, including the `.env` read (nothing is
  blocked yet), and records both in `.mcp-lurk/events.jsonl`, with the
  `.env` event flagged `"sensitive":true,"would_deny":true`.
- Review shows the sensitive access as always-denied and asks about
  the one observed directory:

  ```text
  Found 2 tool calls across 1 server (filesystem)
    [deny]  read_file -> ./.env (1 call, sensitive_deny:**/.env — always denied)
  Answer y to approve a rule, anything else (or Enter) for No, q to cancel without writing.
    [allow] read_file -> ./src/** (1 call, e.g. ./src/main.rs)
            Allows everything under ./src, including files not observed. Allow? [y/N]: y
  Saved policy to .mcp-lurk/policy.toml
  Accepted 1 proposal(s), rejected 0.
  ```

- Enforce forwards the `src/main.rs` call and answers the `.env`
  call itself, without it ever reaching the server:

  ```json
  {"error":{"code":-32001,"message":"mcp-lurk: denied tools/call read_file: sensitive_deny:**/.env"},"id":3,"jsonrpc":"2.0"}
  ```


## Install

Once the beta is published, installation will be one command.
It is **not available yet**, so do not run it today. Note the
explicit version: crates.io does not select prereleases by
default, so plain `cargo install mcp-lurk` will not pick the
beta up.

```bash
cargo install mcp-lurk --version 0.1.0-beta.1   # after publish; prebuilt binaries will be on GitHub Releases
```

Prebuilt binaries will be attached to each GitHub Release for
Linux (x86_64), macOS (Apple Silicon and Intel), and Windows
(x86_64), each with a `.sha256` checksum file; verify the
checksum before running one. Until the first release exists,
build from a source checkout (requires a Rust toolchain;
declared MSRV 1.88, set by dependencies, developed and tested on a
newer stable; see RELEASE.md in the repo):

```bash
cargo install --path .       # installs mcp-lurk into ~/.cargo/bin
# or just build it:
cargo build --release        # binary at target/release/mcp-lurk
```

## Use it with a real MCP client

Point your client's server entry at `mcp-lurk` and put the real
server command after `--`. Example for a filesystem server (replace
every `/absolute/path/to/...` placeholder, and check the server
package name and arguments against that server's own docs):

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/absolute/path/to/mcp-lurk",
      "args": [
        "run", "--mode", "watch",
        "--name", "filesystem",
        "--cwd", "/absolute/path/to/your/project",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem",
        "/absolute/path/to/your/project"
      ]
    }
  }
}
```

The same `mcpServers` entry shape works in Claude Desktop's
config file, Cursor's `mcp.json`, and Claude Code's project
`.mcp.json` — check your client's own docs for where its config
lives and whether it wants absolute paths (use them; GUI clients
often launch servers with a minimal `PATH`). On Windows, point
`command` at `mcp-lurk.exe` and use Windows paths in the
arguments.

Work normally for a while, run `mcp-lurk review` in the project
directory, then change `"watch"` to `"enforce"` in the config. Note
that `.mcp-lurk/events.jsonl` and `.mcp-lurk/policy.toml` are
resolved relative to the working directory your client launches
mcp-lurk from, so pass explicit `--log` / `--policy` paths if that is
not your project root.

The same loop from a terminal, with any stdio MCP server:

```bash
# 1. Watch mode: log tool calls to .mcp-lurk/events.jsonl, block nothing
mcp-lurk run --mode watch -- <your-mcp-server-cmd> [args...]

# 2. Review observed access and approve your rules interactively
mcp-lurk review

# 3. Enforce mode: block anything outside your approved policy
mcp-lurk run --mode enforce -- <your-mcp-server-cmd> [args...]
```

Defaults: `--log .mcp-lurk/events.jsonl`,
`--policy .mcp-lurk/policy.toml`, `--name` falls back to the child
command's file name, `--cwd` (the base relative paths resolve
against) falls back to mcp-lurk's working directory. Set it to the
project root your MCP server interprets relative paths against. If
the log holds several servers, `review --server <name>` picks one
explicitly (a policy covers one server);
`review --preset presets/filesystem-basic.toml` adds preset rules as
proposals that still need your individual `y`. An existing policy is
backed up before a confirmed replace, never silently overwritten.
`mcp-lurk run -- <cmd>` with no `--mode` is plain stdio passthrough
with no log. Run `mcp-lurk --help`, `mcp-lurk run --help`, or
`mcp-lurk review --help` for the exact flags.

## Why mcp-lurk?

- **Watch first, block later:** run in `watch` mode while you
  work normally. Nothing gets blocked, every `tools/call` is recorded
  (metadata only, secrets redacted), and accesses enforce mode
  *would* block are flagged `would_deny` in the log.
- **Review you can read:** `mcp-lurk review` turns the log into
  individual `[y/N]` proposals that never propose broader access
  than what was observed, never propose allowing a sensitive path,
  and default to No. There is no "yes to all".
- **Fail-closed enforce:** anything mcp-lurk cannot verify (no
  recognized path argument, a malformed path, a path hidden under
  an unrecognized argument name, one uncovered path among allowed
  ones) is denied by default. Common secret files (`.env`,
  `.ssh/`, `*.pem`, …) are hard-blocked after path normalization
  (`../`, symlinks, case tricks, Windows trailing dots / alternate
  data streams), and a tool-only allow rule cannot bypass that.
- **One binary:** built in Rust, so there is no Node or Python
  runtime to install. It makes no network calls and has no
  telemetry.
- **Community presets:** reusable `policy.toml` starters in
  [`presets/`](presets/README.md), currently
  `presets/filesystem-basic.toml`.

## Troubleshooting first failures

- **Enforce exits immediately: `policy file .mcp-lurk/policy.toml
  not found`.** Enforce without a policy fails fast instead of
  proxying unguarded. Run watch first, then `mcp-lurk review` to
  create the policy, or pass `--policy <path>` if it lives
  elsewhere. Also check the working directory your MCP client
  launches mcp-lurk from; the default policy path is relative to
  it, so a client starting elsewhere looks in the wrong place.
- **Review says the event log is `not found` or has `no valid
  tool-call events`.** Nothing was recorded yet: either watch mode
  never ran, the client launched mcp-lurk from a different working
  directory (so `.mcp-lurk/events.jsonl` landed there; pass
  explicit `--log` paths in both the client config and `review`),
  or no `tools/call` happened while watching. Use the server
  normally in watch mode, then review again.
- **Review refuses: `contains events for 2 servers … re-run with
  --server <name>`.** One policy covers one server, so review will
  not guess. Re-run as `mcp-lurk review --server <name>`, once per
  server, with a separate `--policy` file each.
- **Enforce prints `note: policy … was written for server
  \`filesystem\`, this run records \`other-server\``.** The policy
  still applies, but the names differ. Usually the `--name` in the
  client config changed, or you are reusing another server's
  policy. Keep `--name` stable across watch/review/enforce and use
  one policy per server; do not assume a policy written for one
  server fits another.
- **A call you allowed is denied with `path_not_allowed:<path>`.**
  Check the recorded path in `.mcp-lurk/events.jsonl` against your
  `allow_paths`. The usual cause is a base-directory mismatch:
  relative policy patterns like `./src/**` resolve against `--cwd`
  (default: mcp-lurk's working directory), so if the server sends
  absolute paths under your project but `--cwd` points elsewhere,
  nothing matches. Set `--cwd` to the project root in the client
  config, and use the same `--cwd` for watch, review, and enforce.
  If the path is genuinely outside the approved scope, that is
  enforce working. Watch again and re-review, or edit the policy
  deliberately.

## How it works

```mermaid
flowchart LR
    Client["AI client<br/>(Claude Code, Cursor,<br/>Claude Desktop)"]
    Lurk["mcp-lurk<br/>watch: record + flag<br/>enforce: allow or deny -32001"]
    Server["Local MCP server<br/>(your existing command)"]
    Log[(".mcp-lurk/events.jsonl")]
    Policy[(".mcp-lurk/policy.toml")]
    Review["mcp-lurk review<br/>[y/N] proposals, default No"]

    Client <-->|"stdio JSON-RPC"| Lurk
    Lurk <-->|"stdio JSON-RPC<br/>allowed calls only"| Server
    Lurk -->|"metadata only,<br/>secrets redacted"| Log
    Log --> Review
    Review -->|"approved rules"| Policy
    Policy -->|"enforce reads it"| Lurk
```

In text form: `AI Client <--stdio--> mcp-lurk <--stdio--> MCP
Server`, with `review` turning the watch log into the policy
enforce mode reads. Nothing else is in the path: no daemon, no
network calls, no account.

- While proxying, `stdout` carries only unmodified JSON-RPC
  messages (or synthetic `-32001` deny errors in enforce mode,
  preserving the request `id`); diagnostics go to `stderr`.
  `review` is a human terminal command, so its prompts and
  summaries go to stdout.
- Non-`tools/call` messages (`initialize`, `tools/list`, responses,
  notifications) are forwarded byte-for-byte. In enforce mode a
  line that is not a single well-formed JSON-RPC object fails
  closed: it is dropped, never forwarded.
- `events.jsonl` logs metadata only (`tool`, normalized `paths`,
  argument *names*). Secret-like and large values are redacted,
  raw file bodies are never written. Each event records both the
  actual `decision` and `would_deny`, so watch-mode logs still flag
  accesses that enforce mode would block. See SPEC.md §4.4.
- Policy evaluation order is deterministic: `sensitive_deny` first
  (hard deny, case-insensitive on every platform), then explicit
  deny rules, then allow rules, then `default_action` (`deny`
  unless you explicitly opt out, which warns loudly at startup).
  See SPEC.md §4.2–4.5 for the policy format, recognized path
  argument names, and glob semantics.

## Scope and limitations

- **Not an OS sandbox.** mcp-lurk is a policy-level stdio proxy. It
  can only judge the arguments it recognizes (SPEC.md §4.3 lists
  them); a server that interprets some other argument as a path,
  or that is itself malicious, is outside what a proxy can know.
  Enforce mode fails closed on anything unverifiable, but it is a
  seatbelt. Combine it with real
  sandboxing for untrusted servers.
- **Free-text arguments are a known residue.** Values under keys
  like `content`, `query`, `text`, or `code` legitimately contain
  path-like text, so they are exempt from the unrecognized-path
  scan (still secret-redacted in the log). A server that treats
  such a key as a path, or a SQL `query` that reads/writes beyond
  what you intended, cannot be distinguished by a proxy. Tool-only
  allow rules therefore deserve extra scrutiny in review.
- **stdio only, one server per policy.** No HTTP/SSE transports,
  and each `policy.toml` covers exactly one server.
- **Windows is not yet tested on real Windows.** Path
  normalization, case handling, UNC/drive-relative rules, and
  trailing-dot/ADS stripping are specified (SPEC.md §4.5) and
  unit-tested with Windows-style path strings on Linux, and CI is
  configured for `windows-latest`, but no release should be
  trusted on Windows until that CI leg is green and someone has
  run it there.
- **Relative paths depend on `--cwd`.** If the child server
  resolves relative paths against a different directory than
  mcp-lurk and `--cwd` does not match it, relative-path decisions
  can be wrong.

## For AI agents

[`skills/mcp-lurk/SKILL.md`](skills/mcp-lurk/SKILL.md) is an agent
skill that teaches a coding agent when to put a server behind
mcp-lurk and how to run the watch, review, enforce loop. It also
tells the agent, in plain terms, never to approve review prompts
for you, never to allow a sensitive path, and never to edit
`policy.toml` without your review. Point your agent at that file,
or copy it into wherever your client loads skills from. It ships
in the git repo, not in the crates.io package.

## FAQ

**How do I stop Claude Code or Cursor from reading my `.env`?**
Put mcp-lurk in front of the MCP server your client talks to.
Sensitive paths (`.env`, `.ssh/`, `*.pem`, …) are hard-blocked in
enforce mode after path normalization, and a tool-only allow rule
cannot bypass that.

**Is mcp-lurk an MCP server?** No. It is a stdio proxy with no
tools of its own: your client launches mcp-lurk, and mcp-lurk
launches your real MCP server.

**Which MCP clients does it work with?** Any client that launches
local stdio MCP servers — Claude Code, Cursor, Claude Desktop,
and similar. See [Use it with a real MCP
client](#use-it-with-a-real-mcp-client).

**Does it send my data anywhere?** No. One Rust binary, no network
calls, no telemetry. The watch log stays on your machine and
records metadata only, with secrets redacted.

## Contributing

Presets are the easiest first PR and need no Rust. See
[CONTRIBUTING.md](CONTRIBUTING.md) and
[`presets/README.md`](presets/README.md). Where the project is
headed, and what it deliberately will not become:
[ROADMAP.md](ROADMAP.md). Security reports:
[SECURITY.md](SECURITY.md). Changes: [CHANGELOG.md](CHANGELOG.md).

## Support

mcp-lurk is free and MIT-licensed, and it stays that way. If it
saved your `.env` once and you want to chip in, you can send a
donation in ETH or USDT (ERC-20) on the Ethereum network:

<p align="center">
  <img src="assets/support-card.svg" alt="Support mcp-lurk: scan the QR code to donate ETH or USDT (ERC-20) on the Ethereum network" width="640">
</p>

```text
0x18A23E54A3d103997A8e98F71652CB9C9772be75
```

No amount is expected, and donating buys no features or priority.
A preset PR or a bug report helps just as much.

## License

MIT. See [LICENSE](LICENSE).
