# AGENTS.md — Coding Agent Instructions for mcp-lurk

Read `SPEC.md` completely before editing any code. Terms are defined in
`GLOSSARY.md`; use that exact vocabulary in code, flags, logs, and tests.

## Non-Negotiable Rules

1. **Strict MVP scope**: Implement only what is listed under "In Scope" in
   `SPEC.md`. Do NOT add HTTP/SSE transports, OS sandboxing, TUIs, web UIs,
   databases, telemetry, or external network calls.
2. **stdout is sacred while proxying**: NEVER use `println!`, `print!`, or
   stdout-directed tracing/logging in the proxy paths (`proxy.rs`,
   `event.rs`, `policy.rs`). All proxy logs, warnings, and debug
   messages MUST write to `stderr` via the best-effort `diag!` macro
   (plain `eprintln!` panics when stderr is broken) or to log files. The only
   exceptions are clap's `--help` / `--version` (never reachable while
   proxying) and `review`, a human terminal command whose `[y/N]`
   prompts and summaries deliberately go to stdout via `writeln!` to an
   injected writer; review warnings still go to stderr.
3. **One vertical slice at a time**: Only implement the single step
   requested by the user. Do not refactor unrelated modules or jump ahead
   to later steps. Never present a stub as working behavior: unimplemented
   paths return an explicit "not implemented yet" error on `stderr` and a
   non-zero exit code.
4. **Tests before or with implementation**: Every behavior change needs an
   automated test (`cargo test`). Include security edge-case tests whenever
   touching path extraction, path matching, or policy evaluation.
5. **Security invariants**:
   - Always normalize paths (collapse `.` and `..`, canonicalize existing
     paths — or the longest existing ancestor — for symlink resolution,
     `\` → `/`) before matching against `policy.toml` (SPEC.md §4.5).
   - Always evaluate `sensitive_deny` BEFORE `allow` rules, case-insensitively
     on every platform. A tool-only allow rule never bypasses it.
   - Enforce mode fails closed (SPEC.md §4.3): no recognized path, a
     malformed path argument, an unrecognized path-like value, or any
     extracted path not covered by an allow rule means deny under the
     default `default_action = "deny"`.
   - Watch mode always records `decision = "allow"` and carries the
     evaluation result in `would_deny` / `would_deny_reason` (SPEC.md §4.4).
   - Never persist raw file contents or sensitive values in
     `events.jsonl`.
   - `review` never proposes a prefix broader than an observed directory,
     never proposes allowing a sensitive path, and defaults every prompt
     to No (`[y/N]`, no "yes to all"; `q` cancels without writing). A
     policy covers one server: a multi-server log needs explicit
     `--server`. An existing policy is never overwritten without explicit
     confirmation plus a backup, and its `sensitive_deny` patterns and
     deny rules are preserved (SPEC.md §4.6).
6. **Dependency discipline**: Keep dependencies minimal. Use `cargo add` to
   pull current stable versions of approved crates: `tokio`, `serde`,
   `serde_json`, `clap`, `toml`, `anyhow`, and `globset`. `globset` was
   added at scaffold stage by explicit decision (SPEC.md §4.5): glob
   matching with correct `*` vs `**` separator semantics is
   security-critical and must not be hand-rolled. Ask before adding any
   other crate.
7. **Graceful error handling**: No `.unwrap()` or `.expect()` on runtime
   input (stdin lines, JSON-RPC payloads, corrupt JSONL, missing files).
   Return clean `anyhow::Result` errors or skip corrupt log lines safely.
8. **Child process cleanup**: Ensure the spawned MCP server child process
   is terminated cleanly when stdin closes or when receiving
   `SIGINT`/`SIGTERM`. No zombie processes.
9. **English only**: All user-facing text, documentation, code comments,
   and test names are written in English. This covers README, SPEC,
   CONTRIBUTING, CHANGELOG, SECURITY, RELEASE, presets, issue/PR
   templates, CLI help and error messages, and launch material — no
   other language anywhere on the project's public surface, so any
   contributor or user worldwide can read, review, and grep it.

## Required Verification Before Finishing Any Task

Run and confirm all pass:

- `cargo fmt --check`
- `cargo clippy --all-targets -- -D warnings`
- `cargo test`

## Coding Style

- Small, cohesive modules matching `SPEC.md`: `main.rs`, `proxy.rs`,
  `event.rs`, `policy.rs`, `review.rs`.
- Prefer clear, idiomatic Rust and concise doc comments over clever
  abstractions.
- Use the exact Ubiquitous Language defined in `SPEC.md` / `GLOSSARY.md`
  (`watch`, `enforce`, `Event`, `Policy`, `Decision`, `would_deny`,
  `Preset`, …).
