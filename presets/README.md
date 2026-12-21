# Presets

A **preset** is a reusable `policy.toml` starter for a specific MCP
server, contributed by the community. Presets are *proposals*, not
approvals: `mcp-lurk review --preset presets/<name>.toml` merges the
preset's `sensitive_deny` patterns into the generated policy and turns
each of its rules into an individual `[y/N]` prompt. Nothing in a
preset is ever auto-allowed.

Current presets:

| Preset | Server | Notes |
|---|---|---|
| `filesystem-basic.toml` | filesystem | Read/write scoped to `src/`, `tests/`, `docs/`; secrets hard-denied |
| `github-basic.toml` | github | Read-only repository, issue, PR and search tools; mutations denied |

## Preset format

A preset is exactly a policy file (SPEC.md Â§4.2) â€” the same strict
parser validates both, so a typo fails fast instead of silently
changing the security posture:

```toml
# Preset: <server name> â€” one line on what this allows and blocks.
# Tool names verified against <official docs URL or tools/list>,
# tested with <server> <version>.
version = 1
server = "<server-name>"
default_action = "deny"
sensitive_deny = [
  "**/.env",
  "**/.env.*",
  "**/.ssh/**",
  "**/id_rsa*",
  "**/*.pem",
  "**/.aws/credentials",
]

# Path rule: matches only if at least one path was extracted and
# EVERY extracted path matches the allow_paths union for this tool.
[[rules]]
tool = "read_file"
action = "allow"
allow_paths = ["./src/**", "./README.md"]

# Tool-only rule (no allow_paths key at all): allows the tool with
# any arguments â€” still subject to sensitive_deny, explicit deny
# rules, and malformed/unrecognized path checks. Use sparingly;
# see safety rules below. (allow_paths = [] is a parse error.)
[[rules]]
tool = "get_weather"
action = "allow"

# Explicit deny, optionally scoped with deny_paths.
[[rules]]
tool = "delete_file"
action = "deny"
reason = "Destructive file deletion disabled by policy"
```

Semantics that matter when writing a preset (SPEC.md Â§4.2â€“4.5):

- Evaluation order: `sensitive_deny` (hard deny, case-insensitive on
  every platform, cannot be bypassed) â†’ explicit deny rules â†’ allow
  rules â†’ `default_action`. Keep `default_action = "deny"`; review
  ignores a preset `default_action = "allow"` with a warning.
- Relative patterns resolve against `--cwd` (default: mcp-lurk's
  working directory), not the preset file's location. `*` stays
  within one path component, `**` as a whole component crosses
  separators and also matches the directory itself.
- Only recognized argument names are extracted as paths (SPEC.md
  Â§4.3). A tool whose path argument has an unrecognized name will be
  denied in enforce mode unless it has a tool-only rule â€” check the
  server's real argument names, not just its tool names.
- A missing `sensitive_deny` key means the built-in defaults; an
  explicit list replaces them. Presets should list theirs explicitly.

## Safety rules for preset authors

1. **Verify tool and argument names** from the server's official
   documentation or a real `tools/list` response. Never guess, never
   copy from memory or an unverified blog post. Cite the source and
   tested server version in the header comment and the PR.
2. **Default-deny, narrow allows.** Scope path rules to the smallest
   directories that make the server useful. Never `./**` for
   read/write, never a home-directory-wide allow.
3. **Tool-only allows are the sharp edge.** They skip path checking
   (sensitive patterns still apply). Do not tool-only-allow tools
   that write, delete, execute code/commands, or make network
   requests unless the PR justifies it explicitly. Remember free-text
   arguments (`content`, `query`, â€¦) are not path-scanned: a
   tool-only-allowed SQL/query tool can do whatever the query says.
4. **Keep the sensitive list.** Start from the built-in patterns
   (`.env`, `.ssh/`, keys, cloud credentials) and add server-specific
   secrets (config files, token stores, database files) as needed.
5. **Say what it blocks.** The header comment states what the preset
   allows, what it deliberately leaves denied, and any tool you chose
   not to allow and why.

## Testing a preset (watch â†’ review â†’ enforce)

```bash
# 1. Watch the real server while using it normally (blocks nothing;
#    check .mcp-lurk/events.jsonl for would_deny flags)
mcp-lurk run --mode watch --name <server-name> --cwd /path/to/project \
  -- <server command> [args...]

# 2. Review: preset rules become individual [y/N] proposals
mcp-lurk review --preset presets/<server-name>.toml --cwd /path/to/project

# 3. Enforce with the generated policy and confirm: allowed calls
#    still work, a .env read is blocked with error -32001, and a
#    call outside the allowed scope is denied and logged
mcp-lurk run --mode enforce --name <server-name> --cwd /path/to/project \
  -- <server command> [args...]
```

In your PR, describe which of these you ran, against which server
version, and paste the relevant (redacted) event lines for a blocked
call. A preset that has never been run against the real server should
be labeled as such â€” or better, opened as a preset-request issue
instead (see `docs/good-first-issues/` in the repo for examples).
