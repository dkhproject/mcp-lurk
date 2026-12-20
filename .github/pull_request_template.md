<!-- Keep PRs small and focused: one fix, feature, or preset. -->

## What & why

<!-- What does this change, and why? Link the issue if there is one. -->

## Checklist

- [ ] `cargo fmt --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes
- [ ] `cargo test` passes (new behavior has a test)
- [ ] No new output to **stdout** in proxy paths (`println!`/`print!`) —
      diagnostics go to stderr; stdout is JSON-RPC only (AGENTS.md rule 2)
- [ ] Security invariants in AGENTS.md / SPEC.md still hold
      (sensitive_deny first, fail-closed enforce, no secrets in the log)
- [ ] Docs updated if behavior or CLI changed (README / SPEC / preset README)

<!-- Preset-only PR? No Rust needed: state the server version you tested
     with and how you verified the tool names (docs or tools/list). -->
