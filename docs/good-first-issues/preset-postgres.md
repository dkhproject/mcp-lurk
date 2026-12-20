# Draft issue: preset for a PostgreSQL MCP server

Labels: `good first issue`, `preset`

## Context

PostgreSQL MCP servers typically expose a free-text SQL query tool
(and sometimes schema/inspection tools) against a database reached
via a connection string that usually contains credentials. Exact
tool and argument names **must be verified** from the chosen
server's official docs or a real `tools/list` response; do not copy
names from memory or this draft.

Important honesty note: mcp-lurk cannot read SQL. `query` is a
free-text key exempt from the unrecognized-path scan (SPEC.md §4.3),
so a tool-only allow on a query tool permits `SELECT`, `UPDATE`,
`DROP`, and `COPY ... TO` alike. Real read-only safety must come
from a read-only database role; this preset must say so.

## Why it's useful

The preset can still (a) allow schema-inspection tools while leaving
the query tool denied until consciously approved, (b) keep any
path-like arguments (e.g. dump/restore files, if the server has
them) away from sensitive locations, and (c) document the residue
and the read-only-role recommendation where users will see it.

## Acceptance criteria (safe, default-deny preset)

- New file `presets/postgres-basic.toml` (name it after the actual
  server if server-specific), following `presets/README.md`.
- `default_action = "deny"`, explicit `sensitive_deny` (built-in
  secret patterns, plus credential files such as `**/.pgpass`).
- Inspection/schema tools allowed only if verified read-only;
  path-taking tools scoped narrowly, never `./**`.
- The free-text query tool is **not** silently tool-only-allowed:
  leave it denied by default with a header comment explaining the
  SQL residue and the read-only-role recommendation, or propose it
  with an unmistakable warning comment. Justify the choice in the PR.
- Header comment cites the docs/`tools/list` source and tested
  server version; no real connection strings or credentials anywhere
  in the preset, PR, or test logs (check redaction in events).

## How to test (watch → review → enforce)

```bash
mcp-lurk run --mode watch --name postgres -- <postgres server command>
# inspect schema, SELECT, then try UPDATE/DROP on a disposable db
mcp-lurk review --preset presets/postgres-basic.toml
mcp-lurk run --mode enforce --name postgres -- <postgres server command>
# confirm what is blocked and document what cannot be; disposable
# database and least-privilege role only
```

## Definition of done

- Preset file merged, added to the table in `presets/README.md`.
- PR shows the verification source, server version, redacted event
  lines (no credentials), and an explicit SQL-residue statement.
- If no safe default exists for the query tool, a preset covering
  only inspection tools + documentation is an acceptable outcome.
