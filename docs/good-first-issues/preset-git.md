# Draft issue: preset for a Git MCP server

Labels: `good first issue`, `preset`

## Context

mcp-lurk ships one preset (`presets/filesystem-basic.toml`). A Git MCP
server is a natural second: agents commonly get one alongside a
filesystem server, and its risk split is clear — inspecting history
(status/log/diff/show-style tools) is usually safe, while tools that
stage, commit, branch, reset, or push change state. Exact tool and
argument names differ between Git MCP servers and **must be verified**
from the chosen server's official docs or a real `tools/list`
response; do not copy names from memory or this draft.

## Why it's useful

"Let the agent read history but not commit/push" is exactly the kind
of least-privilege rule users ask for and rarely write by hand. A
reviewed preset makes it a `[y/N]` decision instead.

## Acceptance criteria (safe, default-deny preset)

- New file `presets/git-basic.toml` (name it after the actual server
  if it is server-specific), following `presets/README.md`.
- `default_action = "deny"`, explicit `sensitive_deny` (at minimum
  the built-in secret patterns, plus `.git/config` — it can contain
  credential-bearing remote URLs — and credential helper files).
- Read-only inspection tools allowed as narrowly as the server
  allows: path rules scoped to the project (`./**` only where the
  argument is the repository root itself and the tool is read-only;
  justify in a comment), or tool-only rules only for tools that take
  no path and cannot mutate.
- Mutating tools (stage/commit/branch/checkout/reset/push/pull or
  equivalents, whatever they are really named) are **not** allowed by
  default: leave them to `default_action = "deny"` or explicit deny
  rules with a `reason`, and say so in the header comment.
- Header comment cites the docs/`tools/list` source and the server
  version tested; lists what is allowed and what stays denied.

## How to test (watch → review → enforce)

```bash
mcp-lurk run --mode watch --name git --cwd /path/to/project -- <git server command>
# use the server normally: status/log/diff, then try a commit
mcp-lurk review --preset presets/git-basic.toml --cwd /path/to/project
mcp-lurk run --mode enforce --name git --cwd /path/to/project -- <git server command>
# confirm: inspection works; commit/push is denied (-32001) and
# logged; reading .git/config is hard-denied
```

## Definition of done

- Preset file merged, added to the table in `presets/README.md`.
- PR shows the verification source, server version, and redacted
  event lines for at least one allowed and one blocked call.
- No Rust changes needed; if the preset cannot express a safe rule
  (e.g. an argument name mcp-lurk does not recognize), say so in the
  PR instead of widening the allow.
