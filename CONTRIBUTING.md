# Contributing to mcp-lurk

Thanks for helping. The most useful contributions right now are
presets for servers people actually run, and reports of setups
where the watch, review, enforce loop breaks.

> Status: beta 0.1.0-beta.1, not yet released. The watch → review →
> enforce loop works (see README.md and SPEC.md). Presets are the
> easiest way in; code PRs are welcome too.

## Add a preset (no Rust required)

1. Fork this repository and create a branch:
   `git checkout -b preset/<server-name>`.
2. Copy `presets/filesystem-basic.toml` to `presets/<server-name>.toml`
   and follow the format and safety rules in
   [`presets/README.md`](presets/README.md).
3. **Verify tool names** against the server's official documentation
   or a real `tools/list` response, never from memory or a blog post.
   Say in the PR where you verified them and which server version you
   tested with.
4. Keep the preset default-deny with narrow allow rules. Never propose
   `./**`, a home-directory-wide allow, or a tool-only allow (no path
   check) for a tool that writes, deletes, executes, or sends network
   requests without explicit justification in a comment.
5. Test it end to end (watch → review with `--preset` → enforce)
   against the real server; `presets/README.md` shows how.
6. Open a Pull Request. Not sure a preset is wanted? Open a
   "Preset request" issue first.

## Development setup

You need a stable Rust toolchain (declared MSRV 1.88, set by
dependencies; development happens on a newer stable). Install
via [rustup](https://rustup.rs), then:

```bash
git clone <repo URL>
cd mcp-lurk
cargo build --bins --examples   # binary + mock MCP server
cargo test
```

Per-OS notes:

- **Linux:** a C linker (`build-essential` on Debian/Ubuntu, or
  your distro's equivalent) is the only extra. The test suite
  and the README's five-minute demo run as written.
- **macOS:** install the Xcode Command Line Tools
  (`xcode-select --install`) for the linker. Everything else is
  the same as Linux.
- **Windows:** rustup's default MSVC toolchain needs the Visual
  Studio Build Tools ("Desktop development with C++" workload).
  Use PowerShell or Windows Terminal; paths in configs and
  policies can use `\` or `/`, and mcp-lurk normalizes them, but
  quote paths containing spaces. Windows is the least-tested
  platform, so a bug report with your exact setup is a real
  contribution, not a nuisance.

## What to expect from the maintainer

This is a one-person project, so no response-time promise with
a number in it. What I will commit to: every issue and PR gets
a reply, including the critical ones; preset PRs get reviewed
for safety (tool names verified, narrow allows) rather than
rubber-stamped; and if something is out of scope, you will hear
that plainly instead of silence. Issues labeled
`good first issue` are genuinely scoped for a first PR, and
`help wanted` means I would merge a good fix, not that I am
dumping work I refuse to do. Security reports follow
[SECURITY.md](SECURITY.md) and jump the queue.

## Code contributions (Rust)

- Read `SPEC.md`, `AGENTS.md`, and `GLOSSARY.md` first. The MVP scope
  in SPEC.md §3 is strict: no HTTP/SSE transports, OS sandboxing,
  TUIs/web UIs, databases, telemetry, or network calls.
- Keep PRs focused on one small fix or feature, with matching tests.
  Security edge cases (path extraction, matching, policy evaluation)
  need tests whenever you touch those areas.
- **stdout is sacred while proxying.** Never write debug output to
  stdout in proxy paths (`println!`/`print!`); diagnostics go to
  stderr or log files. `review` prompts are the one deliberate
  exception (AGENTS.md rule 2).
- Never persist raw file contents or secret values in `events.jsonl`.
- No `.unwrap()`/`.expect()` on runtime input; return clean errors.
- Keep dependencies minimal. Ask before adding a crate.
- Run before opening a PR (CI runs exactly these on
  Ubuntu/macOS/Windows):

  ```bash
  cargo fmt --check
  cargo clippy --all-targets -- -D warnings
  cargo test
  ```

## Reporting security issues

Do not open a public issue for a vulnerability. See
[SECURITY.md](SECURITY.md).
