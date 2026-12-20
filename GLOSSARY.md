# GLOSSARY.md — Ubiquitous Language

Use these exact terms across code, CLI flags, logs, tests, and docs.
Definitions are normative in `SPEC.md`; this file is the quick reference.

- **Watch mode** (`--mode watch`): Observation-only mode. Every message
  passes through untouched; `tools/call` events are recorded. The recorded
  `decision` is always `allow`.
- **Enforce mode** (`--mode enforce`): Guarded mode. Each `tools/call` is
  evaluated against the policy; denied calls get a synthetic JSON-RPC error
  (`-32001`) and never reach the child server.
- **Review** (`mcp-lurk review`): The interactive `[y/N]` command that turns
  observed events into proposed policy rules. Defaults to No; never
  proposes broader access than observed (SPEC.md §4.6).
- **Event**: One JSONL record in `events.jsonl` for a single `tools/call`.
- **Policy**: The declarative TOML rule file (default
  `.mcp-lurk/policy.toml`): `default_action`, `sensitive_deny` patterns,
  and `[[rules]]`.
- **Decision**: The outcome actually applied to a call — `allow` or `deny`.
  In watch mode always `allow`.
- **would_deny**: Whether enforce evaluation would deny the call, whatever
  mode is running. In watch mode this is how sensitive or unverifiable
  accesses are flagged without blocking them; `would_deny_reason` says why.
- **sensitive** (event flag): True when an extracted path matches a
  `sensitive_deny` pattern.
- **sensitive_deny**: Hard-block glob patterns (`.env`, `.ssh/**`, `*.pem`,
  …) evaluated before any allow rule, case-insensitively on every
  platform, with no MVP override.
- **Recognized path argument**: An argument whose name is in the fixed MVP
  list (SPEC.md §4.3 — `path`, `file_path`, `uri`, …) and whose string /
  string-array value mcp-lurk extracts as a filesystem path.
- **Malformed path argument**: A recognized path argument with an
  unverifiable shape (non-string, empty, non-local `file://` host,
  drive-relative Windows path). Denied in enforce mode.
- **Unrecognized path-like argument**: A string under an unknown argument
  name that looks like a path (absolute, `../`, `file://`, or matching
  `sensitive_deny`). Denied in enforce mode so a second path cannot hide
  beside an allowed one.
- **Fail-closed**: In enforce mode with `default_action = "deny"`, anything
  unverifiable — no recognized path, no matching allow rule, malformed or
  unrecognized path-like arguments — is denied, not allowed.
- **Tool-only rule**: An `allow` rule with no `allow_paths` key. The
  explicit way to allow a non-filesystem tool; still subject to
  `sensitive_deny` and the malformed/unrecognized checks. An empty
  `allow_paths = []` is a parse error, not a tool-only rule.
- **Path rule**: An `allow` rule with `allow_paths`. Matches only when at
  least one path was extracted and every extracted path is covered.
- **Base directory** (`--cwd`): What relative policy patterns and relative
  argument paths resolve against. Defaults to mcp-lurk's working directory
  at startup.
- **Normalization**: Turning a path or pattern into absolute, `/`-separated
  form with `.`/`..` collapsed and symlinks resolved before matching.
- **Preset**: A reusable community `policy.toml` template under `presets/`
  for a specific MCP server.
- **Child server**: The real MCP server process mcp-lurk spawns and proxies
  stdio to/from. Must never be left as a zombie.
- **Redaction**: Withholding secret-like or large argument values from
  `events.jsonl` (`arg_keys` are logged, values are not).
