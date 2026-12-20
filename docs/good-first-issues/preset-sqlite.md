# Draft issue: preset for a SQLite MCP server

Labels: `good first issue`, `preset`

## Context

SQLite MCP servers typically expose a free-text SQL query tool (and
sometimes schema/inspection tools) against a local database file.
Exact tool and argument names **must be verified** from the chosen
server's official docs or a real `tools/list` response; do not copy
names from memory or this draft.

Important honesty note: mcp-lurk cannot read SQL. `query` is a
free-text key exempt from the unrecognized-path scan (SPEC.md §4.3),
so a tool-only allow on a query tool permits `SELECT`, `INSERT`,
`DROP`, and `ATTACH` alike. This preset must not pretend otherwise.

## Why it's useful

Even with that limitation, a preset can (a) scope which database
files the server may touch if it takes a path argument, (b) allow
schema-inspection tools while leaving the query tool denied until
the user consciously approves it in review, and (c) document the
residue clearly so users pair it with a read-only database copy or
SQLite-level restrictions.

## Acceptance criteria (safe, default-deny preset)

- New file `presets/sqlite-basic.toml` (name it after the actual
  server if server-specific), following `presets/README.md`.
- `default_action = "deny"`, explicit `sensitive_deny` (built-in
  secret patterns; consider database files outside the project).
- If tools take a database path under a recognized argument name,
  scope path rules to specific project database files/directories —
  never `./**` write access to every `*.db`/`*.sqlite` file.
- The free-text query tool is **not** silently tool-only-allowed:
  either leave it denied by default with a header comment explaining
  the SQL residue and how to approve it consciously, or propose it
  with an unmistakable warning comment. Justify the choice in the PR.
- Header comment cites the docs/`tools/list` source and tested
  server version, and states plainly that mcp-lurk cannot
  distinguish read-only from mutating SQL.

## How to test (watch → review → enforce)

```bash
mcp-lurk run --mode watch --name sqlite --cwd /path/to/project -- <sqlite server command>
# list tables, run a SELECT, try an INSERT/DROP on a throwaway db
mcp-lurk review --preset presets/sqlite-basic.toml --cwd /path/to/project
mcp-lurk run --mode enforce --name sqlite --cwd /path/to/project -- <sqlite server command>
# confirm what the preset actually blocks (and document what it
# cannot); use a disposable database, never a real one
```

## Definition of done

- Preset file merged, added to the table in `presets/README.md`.
- PR shows the verification source, server version, redacted event
  lines, and an explicit statement of the SQL residue.
- If no safe default exists for the query tool, a preset that only
  covers inspection tools + documentation is an acceptable outcome.
