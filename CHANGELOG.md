# Changelog

All notable changes to mcp-lurk are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project adheres to [Semantic Versioning](https://semver.org/)
(pre-1.0: minor versions may break policy/CLI compatibility; breaking
changes will be called out here).

## [Unreleased]

## [0.1.0-beta.1] - unreleased

First public release, as a beta. The complete watch → review →
enforce loop for one local stdio MCP server, built in stages
(below). Beta means: Windows and macOS support is unverified
until CI is green on all three OSes and someone has run it
there, and the CLI and policy format may still change before
0.1.0 stable. Bug reports and setup feedback are the point of
this release. Nothing is published yet, so there is no release
date to write here; it gets one when the beta actually ships.

### Added

- Release-readiness scaffolding (stage 6): CI workflow
  (Ubuntu/macOS/Windows, fmt + clippy + test), tag-triggered release
  workflow building multi-platform binaries with sha256 checksums,
  crates.io package metadata, SECURITY.md, preset contribution docs,
  and a release checklist (RELEASE.md). Nothing is published yet.
- Agent skill at `skills/mcp-lurk/SKILL.md` so coding agents can set
  mcp-lurk up correctly, including the rule that review approval
  stays with the human. Ships in the git repo, not the crate package.
- README rewritten around a five-minute demo against the mock
  server, with troubleshooting for the first failures (missing
  policy, empty log, server-name mismatch, `--cwd` mismatch).

### Fixed

- Final audit pass before release (stage 6): diagnostics no longer
  panic when stderr is broken; a child that closes stdout but stays
  alive no longer hangs the proxy; review prompts neutralize
  control/bidi characters from logs and presets so they cannot spoof
  a `[y/N]` prompt; corrupt or oversized log lines are skipped, not
  fatal; glob metacharacters in the base directory no longer widen
  allow rules; overlong paths fail closed instead of hanging;
  Windows verbatim paths and `file:///C:/...` URIs normalize
  correctly; a pre-existing event log is tightened to `0600` on
  Unix; request-id tracking is bounded on long sessions.

The MVP loop itself, built in stages:

- **Stage 0–1, scaffold:** repository layout, SPEC.md / AGENTS.md /
  GLOSSARY.md, strict MVP scope, and the policy format design
  (fail-closed path extraction, `would_deny`, glob semantics via
  `globset`, anti-over-allow review rules).
- **Stage 2, passthrough proxy:** `mcp-lurk run -- <cmd>` forwards
  stdio byte-for-byte with stderr isolation, EOF/signal lifecycle, and
  exit-code propagation; mock MCP server example for integration
  tests.
- **Stage 3, watch mode:** `--mode watch` records each `tools/call`
  to append-only `.mcp-lurk/events.jsonl` (metadata only, secrets
  redacted, `0600` on Unix), blocks nothing, and flags
  `would_deny`/`sensitive` for accesses enforce mode would block.
- **Stage 4, policy engine + enforce mode:** strict `policy.toml`
  parser and deterministic evaluation (`sensitive_deny` hard deny
  first, then deny rules, allow rules, default deny); `--mode
  enforce` blocks denied calls with a synthetic JSON-RPC error
  `-32001` before they reach the server, drops malformed lines
  fail-closed, and logs allow/deny decisions.
- **Stage 5, interactive review:** `mcp-lurk review` turns observed
  events into a `policy.toml` via individual `[y/N]` prompts
  (default No, no "yes to all", `q` cancels), never proposing broader
  access than observed or allowing sensitive paths; presets become
  proposals, existing policies are preserved/backed up, and one
  policy covers exactly one server.
- Community preset: `presets/filesystem-basic.toml`.

### Known limitations

- Not an OS sandbox; free-text arguments (`content`, `query`, …) are
  exempt from the unrecognized-path scan (SPEC.md §4.3).
- stdio transport only; one server per policy.
- Windows path handling is specified and unit-tested with
  Windows-style strings, but not yet verified on real Windows;
  macOS is likewise unverified until the first green CI run.
