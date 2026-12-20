# mcp-lurk — MVP Specification

> Tagline: **Learn first, lock later.**
>
> Status of this document: the target MVP specification. Implemented
> so far (stage 5): the full watch -> review -> enforce loop —
> `mcp-lurk run` with no `--mode` forwards bytes unchanged and
> records nothing; `--mode watch` forwards bytes unchanged, blocks
> nothing, and records each `tools/call` to `events.jsonl` with
> `would_deny` evaluated against the full policy when `--policy` is
> given explicitly, else against the built-in `sensitive_deny`
> defaults plus the malformed / unrecognized-path checks;
> `mcp-lurk review` turns those events into a reviewed
> `policy.toml` with anti-over-allow grouping and `[y/N]` prompts
> defaulting to No (section 4.6); `--mode enforce` evaluates each
> `tools/call` against the policy (default
> `.mcp-lurk/policy.toml`), forwards allowed calls byte-for-byte,
> blocks denied calls with a synthetic `-32001` error, drops
> malformed lines fail-closed, and logs allow and deny decisions.
> See `README.md` for the implementation status.

## 1. Problem & Goal

Developers connecting local MCP servers to AI coding agents often grant broad
filesystem or tool access because writing least-privilege security policies
from scratch is tedious and error-prone. `mcp-lurk` is a lightweight Rust
stdio proxy that sits transparently between an AI client and an MCP server.
It starts in `watch` mode to record actual `tools/call` activity without
disrupting workflows, summarizes that behavior into human-readable policy
suggestions via `review`, and blocks unauthorized calls in `enforce` mode
using a declarative `policy.toml`.

## 2. Ubiquitous Language

Use these exact terms across code, CLI flags, logs, tests, and docs. The
full glossary, including terms introduced by the amendments in sections
4.3–4.6, lives in `GLOSSARY.md`.

- **Watch mode** (`--mode watch`): Observation-only mode. Every message
  passes through untouched; `tools/call` events are recorded to the event
  log. The recorded `decision` is always `allow`; see `would_deny` below.
- **Enforce mode** (`--mode enforce`): Guarded mode. Each `tools/call` is
  evaluated against `policy.toml`; denied calls return a synthetic JSON-RPC
  error directly to the client and are never forwarded to the child server.
- **Event**: One JSONL record capturing a single `tools/call` invocation
  (timestamp, server name, tool name, extracted/normalized target paths,
  redacted argument keys, decision, `would_deny`, and rule reason).
- **Policy**: The declarative TOML rule file (default:
  `.mcp-lurk/policy.toml`) defining allowed/denied tools, path prefixes, and
  sensitive path patterns.
- **Decision**: The actual outcome applied to a call: `Allow` or
  `Deny { reason, matched_rule }`. In watch mode the decision is always
  `Allow`, even for calls that enforce mode would block.
- **Would-deny** (`would_deny`): Whether policy evaluation — the same
  evaluation enforce mode performs — would deny the call, regardless of the
  mode actually running. This is what makes watch-mode logs useful for
  review: a sensitive access that was allowed while watching is still
  flagged.
- **Recognized path argument**: An argument whose name is in the fixed MVP
  list in section 4.3 and whose value is a string (or array of strings)
  that mcp-lurk extracts and normalizes as a filesystem path.
- **Fail-closed**: In enforce mode, anything mcp-lurk cannot verify — no
  recognized path, no matching allow rule, a malformed path argument, an
  unrecognized path-like value — is denied by default rather than allowed.
- **Preset**: A reusable community-contributed `policy.toml` template stored
  under `presets/` for a specific MCP server.

## 3. Scope (MVP)

### In Scope

- `stdio` JSON-RPC 2.0 proxy wrapping a single child MCP server command.
- CLI subcommands:
  - `mcp-lurk run --mode <watch|enforce> [--policy <path>] [--log <path>] [--name <server>] [--cwd <path>] -- <cmd> [args...]`
  - `mcp-lurk review [--log <path>] [--policy <path>] [--preset <path>]
             [--server <name>] [--cwd <path>]`
- Append-only JSONL event logging (`.mcp-lurk/events.jsonl`) with secret
  redaction and the `decision` / `would_deny` split (section 4.4).
- TOML policy parser & evaluator (`.mcp-lurk/policy.toml`).
- Path extraction from free-form tool arguments with fail-closed enforce
  semantics (section 4.3).
- Path canonicalization / traversal protection (`../`, relative paths,
  symlinks) and the glob semantics of section 4.5.
- Default sensitive deny patterns (e.g. `.env`, `.env.*`, `.ssh/`,
  `id_rsa`, `*.pem`, `.aws/credentials`).
- Interactive `[y/N]` terminal review flow generating/updating
  `policy.toml`, with the anti-over-allow rules of section 4.6.
- Integration test suite using a local mock MCP server over `stdio`.

### Out of Scope (Do Not Build in MVP)

- HTTP / SSE / Streamable HTTP MCP transports.
- OS-level sandboxing (`seccomp`, Seatbelt, Landlock, containers).
- Web dashboard, GUI, TUI frameworks, or desktop app wrappers.
- Cloud sync, accounts, telemetry, or external network calls.
- Real-time interactive approval popups mid-request.

## 4. Architecture & Key Decisions

- **Runtime**: `tokio` async stdio piping (stdin -> child stdin, child
  stdout -> stdout, child stderr -> stderr).
- **Strict stdout isolation**: `stdout` is strictly reserved for MCP
  JSON-RPC frames. All diagnostics, errors, and warnings MUST go to
  `stderr` or files.
- **Line-delimited framing**: Read/write newline-delimited JSON-RPC
  messages. Non-`tools/call` messages (e.g. `initialize`, `tools/list`,
  notifications, server responses) MUST be forwarded byte-for-byte
  unchanged.
- **Deterministic policy evaluation order**:
  1. Check `sensitive_deny` patterns first (hard deny; MVP does NOT allow
     overrides, and a tool-only allow rule does not bypass this step).
  2. Check explicit `deny` tool/path rules.
  3. Check explicit `allow` tool/path rules.
  4. Apply `default_action` (`allow` or `deny`, default `deny` in enforce
     mode). The fail-closed guarantees in section 4.3 assume
     `default_action = "deny"`; a user who explicitly sets
     `default_action = "allow"` opts out of them and mcp-lurk MUST warn
     about that on `stderr` at startup in enforce mode. `review` never
     generates `default_action = "allow"`.
- **No silent secret leaks**: Never write raw file contents, large payloads,
  or common secret values (`api_key`, `token`, `secret`, `password`,
  `authorization`) into `events.jsonl`.

### 4.1 CLI shape

```text
mcp-lurk run --mode <watch|enforce> [--policy <path>] [--log <path>]
             [--name <server>] [--cwd <path>] -- <cmd> [args...]
mcp-lurk review [--log <path>] [--policy <path>] [--preset <path>]
             [--server <name>] [--cwd <path>]
```

Defaults: `--policy .mcp-lurk/policy.toml`, `--log .mcp-lurk/events.jsonl`,
`--name` falls back to the child command's file name, `--cwd` falls back to
the working directory of the mcp-lurk process at startup (section 4.5).
For `review`, `--cwd` is the base directory observed paths are made
relative to (match the `--cwd` used in watch/enforce), and `--server`
selects which server's events to review when the log holds several.
`--mode` may be omitted, meaning plain passthrough with no event
log (watch-only flags are then reported as unused on `stderr`).
Everything after `--` is the child MCP server command and its
arguments, passed through verbatim.

### 4.2 Policy file shape

```toml
version = 1
server = "filesystem"
default_action = "deny"

# Hard blocks evaluated before any allow rule (cannot be bypassed by ../)
sensitive_deny = [
  "**/.env",
  "**/.env.*",
  "**/.ssh/**",
  "**/id_rsa*",
  "**/*.pem",
  "**/.aws/credentials",
]

[[rules]]
tool = "read_file"
action = "allow"
allow_paths = ["./src/**", "./Cargo.toml", "./README.md"]

[[rules]]
tool = "write_file"
action = "allow"
allow_paths = ["./src/**"]

[[rules]]
tool = "delete_file"
action = "deny"
reason = "Destructive file deletion disabled by policy"

# A non-filesystem tool is allowed explicitly with a tool-only rule:
# no allow_paths key at all (see section 4.3).
[[rules]]
tool = "get_weather"
action = "allow"
```

Rule semantics:

- A `deny` rule with no `deny_paths` denies the tool outright. A `deny`
  rule with `deny_paths` denies the call if **any** extracted path matches
  any of its patterns.
- An `allow` rule **with** `allow_paths` (a path rule) matches only when at
  least one path was extracted **and every** extracted path matches at
  least one pattern in the union of `allow_paths` across all allow path
  rules for that tool. One uncovered path denies the whole call.
- An `allow` rule **without** `allow_paths` (a tool-only rule) matches the
  tool regardless of arguments, subject to the earlier evaluation steps:
  `sensitive_deny`, explicit `deny` rules, malformed path arguments, and
  unrecognized path-like values still deny (section 4.3).
- `allow_paths = []` (present but empty) is a policy parse error, not a
  tool-only rule. The absence of the key is the only way to write a
  tool-only rule, so the two meanings can never be confused.
  `deny_paths = []` is likewise a parse error.
- The parser is strict: `version = 1` is required (other versions are
  rejected), unknown fields at the top level or in a rule are parse
  errors (a typo must not silently change the security posture),
  `allow_paths` on a deny rule (or `deny_paths` / `reason` misuse) is
  an error, and invalid globs fail at load time, before the child
  spawns. `default_action` defaults to `deny`. A missing
  `sensitive_deny` key means the built-in defaults; an explicit
  `sensitive_deny = []` means no sensitive patterns. A `server` name
  that differs from the recorded server name only warns.

### 4.3 Path extraction from free-form arguments, and fail-closed enforce

MCP `tools/call` arguments are free-form JSON; there is no schema mcp-lurk
can rely on to know which argument is a path. The MVP therefore uses a
fixed, documented extraction rule plus fail-closed defaults, so that an
unknown argument name cannot be used to smuggle a path past the policy.

**Recognized path argument names** (exact, case-sensitive match; both
snake_case and camelCase spellings are listed explicitly):

```text
path, paths, file_path, filePath, filepath, file, files, filename,
file_name, fileName, directory, directory_path, directoryPath, dir,
dir_path, folder, folder_path, root, root_path, rootPath,
source_path, sourcePath, destination_path, destinationPath, src, dest,
source, destination, from_path, to_path, old_path, new_path,
target_path, targetPath, uri, file_uri, fileUri
```

Extraction rules:

- The arguments object is searched recursively: recognized names are
  honoured at any nesting depth (e.g. inside an array of edit objects),
  because servers do nest paths. Argument *values* under unrecognized names
  are never treated as paths by name alone.
- A recognized name with a **string** value yields one path. A recognized
  name with an **array of strings** yields one path per element. Nested
  arrays are not flattened.
- A recognized name with any other shape (number, boolean, object, array
  containing non-strings, empty string) is a **malformed path argument**:
  mcp-lurk cannot verify what the server will do with it, so in enforce
  mode the call is denied (`reason = "malformed_path_argument:<name>"`)
  and in watch mode `would_deny = true` with that reason. A tool-only
  allow rule does not override this.
- `uri` / `file_uri` / `fileUri` values are paths only when they are
  `file://` URIs (scheme matched case-insensitively, so
  `FILE:///etc/passwd` is extracted and judged, not waved through). A `file://` URI is percent-decoded; an empty host or
  `localhost` is accepted, any other host is malformed (denied as above).
  A **non-file URI** (`https://…`, `git://…`, …) is not a filesystem path:
  it is not added to `paths`, and it does not by itself allow or deny the
  call. If the call has no other recognized path, the fail-closed rule
  below applies — so a network-fetch tool needs an explicit tool-only
  allow rule, which is exactly the decision the user should make
  consciously.
- Generic names such as `input`, `output`, `name`, `query`, or `content`
  are deliberately **not** recognized: they too often carry non-path data.

**Unrecognized path-like values.** A call could carry an allowed recognized
path and hide a second path under an unknown name. To close that hole,
mcp-lurk additionally scans string values under unrecognized names
(recursively) for path-like content: an absolute path, a `../` traversal, a
`file://` URI, or a value matching a `sensitive_deny` pattern. A hit is an
**unrecognized path-like argument**: enforce denies it
(`reason = "unrecognized_path_argument:<name>"`), watch flags
`would_deny = true`. Known free-text keys are exempt from this scan because
their values legitimately contain path-like text: `content`, `text`,
`query`, `search_query`, `prompt`, `message`, `code`, `old_text`,
`new_text`, `replacement`, `data`, `description`, `title`. Exempt keys are
still subject to secret redaction in the event log. This scan is a
heuristic, not a proof: a server that interprets an exempt key as a path
is outside what a stdio proxy can know, which is one reason mcp-lurk is a
policy layer, not an OS sandbox (see README limitations).

**Fail-closed enforce rule.** In enforce mode with
`default_action = "deny"`:

- A `tools/call` with **no extracted path** and no matching tool-only allow
  rule is denied (`reason = "no_recognized_path"` if the tool has allow
  path rules, otherwise `default_deny`). Renaming a path argument to
  something mcp-lurk does not recognize therefore cannot bypass the
  policy; it makes the call unverifiable, and unverifiable is denied.
- A call whose extracted paths are not **all** covered by allow patterns
  is denied.
- A non-filesystem tool (weather, search, time, …) is allowed only by an
  explicit tool-only allow rule (section 4.2). `review` proposes such
  rules separately and worded as "allow this tool with any arguments"
  (section 4.6), never silently.

### 4.4 Event log: `decision` vs `would_deny`

`events.jsonl` is append-only, one JSON object per `tools/call` line.
Non-tool messages are not logged. Fields:

| Field | Type | Meaning |
|---|---|---|
| `ts` | string (ISO-8601 UTC) | When the call was observed |
| `server` | string | `--name`, else child command file name |
| `tool` | string | `params.name` of the `tools/call` |
| `paths` | string[] | Extracted, normalized absolute paths (`/` separators); may be empty |
| `arg_keys` | string[] | Top-level argument names only — never values |
| `path_args` | string[] | Recognized argument names that yielded paths |
| `redacted` | bool | True if a secret-like or large value was withheld |
| `sensitive` | bool | True if any extracted path matches `sensitive_deny` |
| `decision` | `"allow"` \| `"deny"` | The outcome actually applied |
| `would_deny` | bool | Whether enforce evaluation would deny this call |
| `reason` | string | Reason for the actual decision |
| `would_deny_reason` | string \| null | Reason enforce would deny, else null |

Semantics:

- **Watch mode**: `decision` is always `"allow"` and `reason` is
  `"watch_mode"`, because nothing was blocked. `would_deny` carries the
  evaluation result: with an explicit `--policy` the full evaluation
  of sections 4.2–4.3 runs (the default policy path is deliberately
  not auto-loaded in watch mode, so a stale policy cannot silently
  change what a watch session flags); without one, evaluation is
  against the built-in `sensitive_deny` defaults plus the malformed /
  unrecognized-path-like checks, so a first watch session already
  flags `.env` access without flagging every not-yet-allowed tool.
- **Enforce mode**: `decision` is the evaluation result, `reason` is the
  evaluation reason, and `would_deny` mirrors `decision == "deny"` (with
  `would_deny_reason` equal to `reason` when denied, else null). The
  schema is identical in both modes so `review` and tooling never need
  mode-specific parsing.

Examples (watch mode; note the `.env` line — allowed because watch mode
blocks nothing, but flagged):

```jsonl
{"ts":"2026-12-20T09:14:02Z","server":"filesystem","tool":"read_file","paths":["/project/src/main.rs"],"arg_keys":["path"],"path_args":["path"],"redacted":false,"sensitive":false,"decision":"allow","would_deny":false,"reason":"watch_mode","would_deny_reason":null}
{"ts":"2026-12-20T09:15:41Z","server":"filesystem","tool":"write_file","paths":["/project/src/lib.rs"],"arg_keys":["path","content"],"path_args":["path"],"redacted":true,"sensitive":false,"decision":"allow","would_deny":false,"reason":"watch_mode","would_deny_reason":null}
{"ts":"2026-12-20T09:18:09Z","server":"filesystem","tool":"read_file","paths":["/project/.env"],"arg_keys":["path"],"path_args":["path"],"redacted":false,"sensitive":true,"decision":"allow","would_deny":true,"reason":"watch_mode","would_deny_reason":"sensitive_deny:**/.env"}
```

The same `.env` call under enforce mode:

```jsonl
{"ts":"2026-12-20T09:20:00Z","server":"filesystem","tool":"read_file","paths":["/project/.env"],"arg_keys":["path"],"path_args":["path"],"redacted":false,"sensitive":true,"decision":"deny","would_deny":true,"reason":"sensitive_deny:**/.env","would_deny_reason":"sensitive_deny:**/.env"}
```

### 4.5 Glob semantics, relative paths, and Windows

**Base directory.** Relative paths — in policy patterns (`./src/**`) and in
tool arguments (`src/main.rs`) — are resolved against `--cwd` if given,
otherwise the working directory of the mcp-lurk process at startup. They
are *not* resolved against the policy file's location. Users should set
`--cwd` to the project root the MCP server itself interprets relative
paths against; if the child server runs with a different working directory
than mcp-lurk and `--cwd` is not set to match, relative-path decisions can
be wrong. Absolute paths are used as-is (after normalization).

**Normalization before matching.** Both patterns and extracted paths are
normalized the same way: `\` separators become `/`, `.` and `..` components
are collapsed lexically, duplicate separators collapse, and — for paths
that exist on disk — symlinks are resolved (`std::fs::canonicalize`); for
paths that do not exist yet (typical for writes), the longest existing
ancestor is canonicalized and the remaining components appended lexically.
Matching always happens on the resulting absolute, `/`-separated form, so
`src/../.env`, `./.env`, and a symlink to `.env` all match `**/.env`.

**Pattern language** (implemented with the `globset` crate — see the
dependency decision below — configured with literal-separator semantics):

- `*` matches any sequence of characters **within one path component**; it
  never crosses `/`. `./src/*` matches `./src/main.rs` but not
  `./src/nested/main.rs`.
- `?` matches exactly one character that is not `/`.
- `**` as a **whole component** matches zero or more components and crosses
  separators: `./src/**` matches `./src/main.rs` and
  `./src/nested/main.rs`, and the evaluator also treats it as matching
  `./src` itself (the directory), regardless of glob-library quirks.
  Likewise `**/.ssh/**` matches the `.ssh` directory itself and everything
  under it. `**` inside a component (e.g. `a**b`) is not special and
  behaves like `*`.
- `[...]` character classes and `{a,b}` alternation are supported as
  provided by `globset`, but neither `review` nor the shipped presets
  generate them. Backslash is a separator, never an escape, so a literal
  `[` in a filename cannot be escaped in a pattern in the MVP.
- A relative allow/deny pattern is resolved against the base directory
  first (`src/**` and `./src/**` are equivalent). A `sensitive_deny`
  pattern starting with `**/` is a suffix pattern matched against the
  whole normalized absolute path at any depth. A `sensitive_deny` pattern
  with no `/` at all (e.g. `*.pem`) matches the file name component at any
  depth. Any other `sensitive_deny` pattern (e.g. `secrets/**`) is
  resolved like a rule pattern against the base directory, so a
  relative pattern can never silently match nothing. Presets always
  write the explicit `**/` form. Sensitive matching also tries the
  path with Windows trailing dots/spaces and an alternate-data-stream
  suffix stripped from the final component (`.env.`, `.env:stream`),
  which a Windows filesystem would resolve to the sensitive file.

**Case sensitivity.**

- `sensitive_deny` matching is **always case-insensitive**, on every
  platform, so `.ENV` or `ID_RSA` cannot slip past on a case-insensitive
  filesystem (default Windows and macOS setups).
- Allow/deny rule matching is case-sensitive on Unix (including macOS —
  a differently-cased path simply fails to match an allow rule and is
  denied, which fails closed) and case-insensitive on Windows, where the
  filesystem itself is case-insensitive and case-sensitive matching would
  only produce false denies. The drive letter is folded the same way.

**Windows paths.** `C:\project\src` normalizes to `C:/project/src`; UNC
paths `\\server\share\file` normalize to `//server/share/file` and are
matched in that form. Drive-relative paths (`C:foo`, relative to the
per-drive working directory) are ambiguous and are treated as malformed
path arguments (denied in enforce, `would_deny` in watch). Policy patterns
on Windows may be written with either separator; they are normalized
identically.

**Dependency decision: `globset`.** The blueprint baseline crates are
`tokio`, `serde`, `serde_json`, `clap`, `toml`, `anyhow`. Glob matching
with correct `*` vs `**` separator semantics is security-critical and easy
to get subtly wrong by hand, so **`globset` is added as an approved
dependency now** (scaffold stage, via `cargo add globset`) rather than
deferred: it is the matcher used by ripgrep, supports literal-separator and
case-insensitive matching natively, and compiles pattern sets efficiently.
It is exercised by the watch-mode `sensitive_deny` matcher (stage 3)
and will be reused by the policy engine. `AGENTS.md` lists it
accordingly.

### 4.6 Review: anti-over-allow grouping

`mcp-lurk review` turns observed events into proposed rules. Because an
over-broad allow rule silently defeats the product, grouping is
conservative by construction:

- Proposals are grouped per **(server, tool, observed directory)**. The
  observed directory is the parent directory of an observed file path. A
  proposal is `<observed-directory>/**` for that tool only, and the prompt
  states plainly that this allows the whole directory, including files not
  yet observed, with the observed call count and example paths shown.
- **No widening merges.** Directories are never merged into a common
  prefix: observed `src/auth/` and `src/public/` produce two proposals,
  never `src/**`. Proposals are never widened to a parent directory, the
  project root (`./**`), the home directory, or `/`. The only way a
  broader rule enters the policy is the user editing `policy.toml` by
  hand.
- A file observed directly in the base directory (e.g. `./Cargo.toml`) is
  proposed as that exact file, not as `./**` or `./*`.
- **Sensitive paths are never proposed as allow.** Events with
  `sensitive = true` or a `sensitive_deny` would-deny reason are shown as
  denied-by-default information; the corresponding `sensitive_deny`
  patterns are always written to the generated policy. There is no prompt
  that can allow them.
- Events with no extracted path produce, at most, a **tool-only allow**
  proposal worded explicitly ("allow `<tool>` with any arguments — no path
  check beyond sensitive patterns"). Events flagged
  `unrecognized_path_argument` produce no allow proposal at all, only a
  warning naming the tool and argument.
- **Safe default answer.** Every proposal is confirmed individually with
  `[y/N]`; pressing Enter, EOF, or any input other than an explicit `y` /
  `yes` means **No**. There is no "yes to all". Each rule the user accepts
  is therefore a rule the user saw, at the exact breadth proposed.
- Re-running `review` against an existing policy preserves existing
  `sensitive_deny` patterns and `deny` rules, does not duplicate rules,
  and never widens an existing rule.
- **One server per policy.** If the log contains events for several
  servers, `review` stops, lists them, and requires an explicit
  `--server <name>`; rules are never mixed across servers silently.
  An existing policy written for a different server is likewise
  refused rather than merged.
- **Presets are proposals, not approvals.** `--preset` is parsed and
  validated before any prompt (a broken preset fails fast). Its
  `sensitive_deny` patterns merge into the generated policy; each of
  its rules becomes an individual `[y/N]` proposal (path rules one
  proposal per pattern), never an auto-allow. A preset
  `default_action = "allow"` is ignored with a warning: generated
  policies always use `default_action = "deny"`.
- **Existing policy is never silently overwritten.** It must parse
  validly or review refuses; replacing it needs a separate explicit
  confirmation (default No) and first copies it to a unique
  `policy.toml.bak` backup. Proposals already granted exactly by the
  existing policy are shown as kept, not re-prompted. The generated
  policy is validated by the same parser enforce uses and written
  atomically (temp file + rename, `0600` on Unix).
- **`q` cancels** the whole review at any prompt and writes nothing.
  Rejecting every proposal writes nothing either, unless the user
  then explicitly confirms a default-deny policy carrying only
  `sensitive_deny`. A missing, empty, or all-corrupt log is an error
  telling the user to watch first; no empty policy is written.
  Previously denied calls (from an enforce session in the same log)
  are marked as such on their proposals; calls denied by an explicit
  deny rule or flagged malformed/unrecognized produce warnings, not
  allow proposals.

Example flow:

```text
$ mcp-lurk review
Found 3 tool calls across 1 server (filesystem)
  [deny]  read_file -> ./.env (1 call, sensitive_deny:**/.env — always denied)
Answer y to approve a rule, anything else (or Enter) for No, q to cancel without writing.
  [allow] read_file -> ./src/** (1 call, e.g. ./src/main.rs)
          Allows everything under ./src, including files not observed. Allow? [y/N]: y
  [allow] write_file -> ./src/** (1 call, e.g. ./src/lib.rs)
          Allows everything under ./src, including files not observed. Allow? [y/N]: n
Saved policy to .mcp-lurk/policy.toml
Accepted 1 proposal(s), rejected 1.
Next: mcp-lurk run --mode enforce --policy .mcp-lurk/policy.toml -- <your-mcp-server-cmd>
```

## 5. Edge Cases & Error Handling

- **Path traversal**: Resolve relative paths against `--cwd` or the
  mcp-lurk working directory; lexically collapse `.` and `..` before
  matching; resolve symlinks as described in section 4.5.
- **Malformed JSON line**: In `watch` mode (and plain passthrough) it
  is forwarded unchanged, never logged as an event, and warned about
  on `stderr` once plus a summary count at client EOF (not per-line
  spam). Lines over 16 MiB are likewise forwarded but not inspected
  or logged, with a `stderr` warning. In **enforce mode malformed
  lines fail closed**: a line that does not parse as a single
  JSON-RPC object — unparseable bytes, a batch array or scalar,
  duplicate object keys at any depth (another parser might honour
  the first key where serde_json honours the last), a non-string
  `method`, or a line over 16 MiB — is **dropped, never forwarded**,
  warned about once plus a summary count, and the connection stays
  alive for subsequent lines. A denied `tools/call` notification
  (no `id`) is dropped without a response but still logged; an
  `id: null` request is answered with `id: null`. Synthetic deny
  responses are written by the same writer task as child stdout, so
  they can never interleave with or split a child line, and a deny
  response is held until responses to earlier forwarded requests
  have been written (request order is preserved; if the child dies,
  queued deny responses flush rather than being lost).
- **Truncated/corrupt line in `events.jsonl`**: During `review`, skip
  invalid lines, count them, and print a single summary warning to
  `stderr`.
- **Child process lifecycle**: On client EOF, close the child's stdin,
  wait for it, and exit with the child's exit code. On `SIGINT` or
  `SIGTERM`, close the child's stdin (its graceful shutdown signal),
  give it a short grace period, then kill and reap it if needed — no
  zombie process remains — and exit `128 + signal` (130 / 143). A child
  killed by a signal likewise maps to `128 + signal` on Unix. Spawn
  failure reports the command on `stderr`, exits non-zero, and writes
  nothing to `stdout`.
- **Event log cannot be opened in `watch` or `enforce` mode**: Fail
  fast before spawning the child, with a clear error on `stderr` —
  watch mode that silently records nothing would be a lie. The log
  file is created append-only with parent directories as needed and
  `0600` permissions on Unix. A write failure mid-run warns once on
  `stderr`; forwarding/enforcement continues.
- **Missing or invalid `policy.toml` in `enforce` mode**: Fail fast
  before spawning the child, with a clear error on `stderr`
  instructing the user to run `--mode watch` and `mcp-lurk review`
  first (or pass `--policy`). Enforce never proxies unguarded.
- **Synthetic deny response**: Preserve the incoming JSON-RPC `id` and
  `jsonrpc: "2.0"` field; return an `error` object (`code: -32001`, clear
  `message` naming the tool/path/rule) so the AI agent receives actionable
  feedback.

## 6. Verification & Acceptance Criteria

The MVP is done when all of the following hold, verified by automated
tests against a local mock MCP server:

1. Pure passthrough passes `initialize`, `tools/list`, and `tools/call`
   round-trips against the mock MCP server without altering message
   payloads.
2. In `--mode watch`, all `tools/call` calls succeed and append valid JSON
   lines to `.mcp-lurk/events.jsonl` while non-tool messages are omitted
   from the log.
3. In `--mode watch`, sensitive argument values (e.g. `API_KEY=sk-test123`)
   are redacted (`[REDACTED]`) before hitting `events.jsonl`.
4. In `--mode enforce`, calls targeting `.env` or `src/../.env` or escaping
   the allowed directory are blocked with JSON-RPC error `-32001`, and the
   mock server confirms zero calls were received.
5. `mcp-lurk review` parses a sample `events.jsonl`, groups tools/path
   prefixes, accepts simulated `[y/N]` stdin confirmations, and writes a
   valid `policy.toml` that immediately works under `--mode enforce`.
6. Corrupt lines in `events.jsonl` are skipped without panicking during
   `review`.
7. Zero debug text ever leaks to `stdout`.
8. Watch-mode events for sensitive paths record `decision: "allow"` with
   `would_deny: true` and `sensitive: true` (section 4.4); enforce-mode
   events for the same call record `decision: "deny"`.
9. Enforce mode fails closed: a `tools/call` whose path hides under an
   unrecognized argument name, a call with a malformed path argument, and
   a call with one allowed plus one uncovered path are all denied with
   `-32001`; a non-filesystem tool is allowed only via an explicit
   tool-only rule, and a tool-only rule still cannot reach `.env`.
10. Glob semantics hold under test: `*` does not cross `/`, `**` does,
    `./src/**` matches `./src` itself, relative patterns resolve against
    `--cwd`, `sensitive_deny` matching is case-insensitive everywhere, and
    Windows-style paths (`C:\…`, UNC, drive-relative rejection) normalize
    as specified in section 4.5.
11. `review` never proposes a prefix broader than an observed directory,
    never proposes allowing a sensitive path, defaults every prompt to No
    (Enter/EOF/invalid input writes no allow rule), and has no
    "yes to all".
12. No zombie child process remains after client EOF, `SIGINT`, or
    `SIGTERM`; `cargo fmt --check`,
    `cargo clippy --all-targets -- -D warnings`, and `cargo test` all pass.
