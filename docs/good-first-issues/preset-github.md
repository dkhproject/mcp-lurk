# Draft issue: preset for a GitHub MCP server

Labels: `good first issue`, `preset`

## Context

GitHub MCP servers expose API tools (issues, pull requests, repos,
search, …) authenticated with a token. There are usually no
filesystem paths to scope: most rules will be tool-only, which makes
the read/write split the whole security decision. Exact tool and
argument names **must be verified** from the chosen server's official
docs or a real `tools/list` response; do not copy names from memory
or this draft. Note some servers also offer read-only modes or
toolset toggles of their own — check, and prefer composing with them
over duplicating them.

## Why it's useful

A token with broad scopes plus an agent that can merge PRs or edit
repo settings is a common footgun. A default-deny preset that allows
read/search tools and leaves every mutating tool to an explicit
review decision is immediately valuable.

## Acceptance criteria (safe, default-deny preset)

- New file `presets/github-basic.toml` (name it after the actual
  server if server-specific), following `presets/README.md`.
- `default_action = "deny"`, explicit `sensitive_deny` kept (it still
  guards any path-like arguments and costs nothing).
- Only clearly read-only tools (get/list/search-style, as really
  named) get tool-only allow rules, each justified by the verified
  tool description. If a "read" tool can also write depending on
  arguments, it does not qualify.
- Mutating tools (create/update/merge/delete/comment/review or
  equivalents) are not allowed by default; explicit deny rules with
  `reason` for the most destructive ones are welcome.
- Header comment cites the docs/`tools/list` source and tested
  server version, states that tool-only rules have no argument-level
  scoping (mcp-lurk cannot limit which repo/org a call targets), and
  recommends a least-privilege token regardless of the preset.

## How to test (watch → review → enforce)

```bash
mcp-lurk run --mode watch --name github -- <github server command>
# search/read issues and PRs; attempt a comment or PR creation on a
# throwaway repo you own
mcp-lurk review --preset presets/github-basic.toml
mcp-lurk run --mode enforce --name github -- <github server command>
# confirm: reads work; the mutating call is denied (-32001) and
# logged; never test writes against a repo you do not own
```

## Definition of done

- Preset file merged, added to the table in `presets/README.md`.
- PR shows the verification source, server version, and redacted
  event lines for an allowed read and a blocked write.
- The PR explicitly lists which tools were left denied and why.
