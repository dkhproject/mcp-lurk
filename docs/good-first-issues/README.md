# Good first issues (local drafts)

Draft issue texts kept in the repo until the public GitHub repo
exists. When it does, paste each file below as a GitHub issue with
labels `good first issue` + `preset` (see RELEASE.md). They are
deliberately **not** presets: the tool names for these servers have
not been verified against primary sources yet, and mcp-lurk presets
must never guess tool names (see `presets/README.md`). Verifying them
is part of each issue.

| Draft | Preset wanted |
|---|---|
| [preset-git.md](preset-git.md) | Git MCP server |
| [preset-sqlite.md](preset-sqlite.md) | SQLite MCP server |
| [preset-github.md](preset-github.md) | GitHub MCP server |
| [preset-postgres.md](preset-postgres.md) | PostgreSQL MCP server |

Common rules for all four (also stated in each draft):

- Verify every tool name **and argument name** against the server's
  official documentation or a real `tools/list` response; cite the
  source and tested server version in the preset header and the PR.
- Default-deny, narrow allows, sensitive patterns kept/extended.
- Tool-only allows (no path check) need explicit justification —
  especially for write/delete/execute/network tools and free-text
  query tools.
- Test watch → review (`--preset`) → enforce against the real
  server and report what was blocked.
