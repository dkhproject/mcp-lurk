---
name: mcp-lurk
description: Put a local MCP server behind a least-privilege policy with mcp-lurk. Use when a user connects a local stdio MCP server (filesystem, git, database, ...) to an AI client and wants to limit what it can touch, or asks how to stop an MCP server from reading secrets like .env or ~/.ssh. Covers watch, human review, then enforce.
---

# mcp-lurk: learn first, lock later

mcp-lurk is a stdio proxy that sits between an AI client and one
local MCP server. It watches real `tools/call` traffic, asks the
human to approve rules one at a time, and then blocks anything
outside the approved policy with JSON-RPC error `-32001`.

Read the project README and SPEC.md for exact flags and limits.
Two limits matter before you promise anything: mcp-lurk is not an
OS sandbox, and free-text arguments (`content`, `query`, `text`,
`code`) are not path-scanned. A malicious server process is not
contained by this tool.

## When to use it

- A user is about to give an agent a filesystem or database MCP
  server and has no policy for it.
- A server can reach more than the project it serves, for example
  a filesystem server rooted at a home directory.
- The user wants an audit trail of which paths a server was asked
  to touch. Watch mode logs metadata only; secret values and file
  bodies are never written to the log.
- The user asks "what would this server actually access?" Watch
  mode answers that from real calls instead of guesses.

Do not use it for HTTP/SSE MCP servers. mcp-lurk speaks stdio
only, and one policy file covers one server.

## Set it up

Install status changes over time, so check the README first. As of
0.1.0-beta.1 (unreleased) there is no crates.io package and no
prebuilt binary; build from a source checkout:

```bash
cargo install --path .   # from the mcp-lurk checkout
```

Once the README says the beta is published,
`cargo install mcp-lurk --version 0.1.0-beta.1` replaces that
(crates.io does not select prereleases by default, so the
explicit version matters; plain `cargo install mcp-lurk` is for
0.1.0 stable and later). Never tell a user a command works before checking
which of those is true.

Then wrap the server command in the client's MCP config. Keep the
server command and arguments exactly as they were, and put
mcp-lurk in front:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "/absolute/path/to/mcp-lurk",
      "args": [
        "run", "--mode", "watch",
        "--name", "filesystem",
        "--cwd", "/absolute/path/to/project",
        "--",
        "<original server command>", "<original args>"
      ]
    }
  }
}
```

Three settings cause most setup failures:

- `--name` identifies the server in the log and the policy. Pick
  one name per server and keep it identical across watch, review,
  and enforce.
- `--cwd` is the base relative paths and policy patterns resolve
  against. Set it to the project root the server itself treats as
  its working directory. A wrong `--cwd` is the most common cause
  of "I allowed `src/` but it still gets denied".
- `.mcp-lurk/events.jsonl` and `.mcp-lurk/policy.toml` are
  relative to the directory the client launches mcp-lurk from.
  If that is not the project root, pass absolute `--log` and
  `--policy` paths.

## The loop

1. **Watch.** Leave the client in `--mode watch` while the user
   works normally. Nothing is blocked. Check
   `.mcp-lurk/events.jsonl` for `"would_deny":true` entries; those
   are calls enforce mode would stop, including sensitive paths
   like `.env`.
2. **Review, with the human.** Run `mcp-lurk review` in a terminal
   the user can see. Each proposal needs its own `y`; Enter means
   No, `q` cancels without writing. If the log holds several
   servers, review refuses to guess: re-run with
   `--server <name>` and a separate `--policy` per server.
   `--preset presets/<name>.toml` adds preset rules as proposals;
   they still need individual approval.
3. **Enforce.** Change `"watch"` to `"enforce"` in the client
   config and restart the client. Denied calls return error
   `-32001` and never reach the server. If enforce exits with
   `policy file ... not found`, the policy path is wrong or review
   never ran; fix that instead of falling back to watch silently.

After enforce is on, a `path_not_allowed:<path>` denial means the
call fell outside the approved scope or `--cwd` is wrong. Check
the recorded path in the event log before widening anything.

## Rules for agents

- **Never approve review prompts on the user's behalf.** The whole
  point of review is a human deciding. You may explain a proposal
  and what it allows; the `y` is theirs. Do not pipe `y` answers
  into `mcp-lurk review` to make setup "just work".
- **Never allow a sensitive path.** `.env`, `.ssh/`, private keys,
  cloud credentials and the rest of `sensitive_deny` are hard
  blocks with no override. If a task seems to need one, stop and
  tell the user why, and let them read the file themselves.
- **Never edit `policy.toml` without human review.** No widening
  `allow_paths`, no `default_action = "allow"`, no tool-only allow
  for a tool that writes, deletes, executes, or sends network
  requests, unless the user has seen the exact change and agreed
  to it. Prefer re-running watch and review over hand edits.
- **Never present watch mode as protection.** Watch blocks
  nothing. Only enforce blocks, and only within the limits above.
- **Verify tool and argument names** from the server's own docs
  or a real `tools/list` response before writing a preset. Do not
  guess names from memory.
- If something fails, quote the exact stderr message to the user.
  mcp-lurk diagnostics go to stderr; stdout is JSON-RPC only, so
  never add debug output to stdout in the proxy path.
