# RELEASE.md — v0.1.0-beta.1 checklist (beta first, then 0.1.0 stable)

Ordered checklist for the first release, which is a **beta**
(`0.1.0-beta.1`), not 0.1.0 stable. The beta secures the crate
name and collects real-world feedback; 0.1.0 stable follows once
CI is green on Ubuntu, macOS, and Windows and the first beta
feedback is in (step 6). **Nothing here has been done yet**: no
public repo, no CI run, no crates.io publish, no pushed tag. Work
top to bottom; do not skip ahead to publish/tag steps. Items marked
**[DECISION: Dennis]** need Dennis's explicit call.

## Current publish blockers (as of stage 6, 2026-12-20)

1. No public GitHub repository exists, so `repository` (and
   `homepage`/`documentation`) in Cargo.toml are intentionally empty.
2. CI has never run. In particular the `windows-latest` leg is
   unverified — the code has never run on real Windows.
3. The crate name `mcp-lurk` was free on crates.io when checked on
   2026-12-20, but a name is only secured by actually publishing;
   someone else could take it first.
4. Declared MSRV `rust-version = "1.88"` is the dependency floor
   (globset 0.4.22 declares 1.88; clap/toml/tokio declare 1.85) and
   has **not** been verified on a real 1.88 toolchain — development
   used Rust 1.100.1. Either verify with `rustup toolchain install
   1.88` + fmt/clippy/test before publishing, or accept and document
   the risk.
5. `cargo package` / `cargo publish` need a clean, committed tree
   (no `--allow-dirty` for the real publish).

## Verified locally in stage 6 (2026-12-20)

Toolchain: `rustc 1.100.1`, `cargo 1.100.1`. All three AGENTS.md
checks pass locally: `cargo fmt --check`,
`cargo clippy --all-targets -- -D warnings`, `cargo test`
(78 tests). Both workflow YAML files and the issue-template YAML
parse cleanly (Python `yaml.safe_load`).

`cargo package --list --allow-dirty` (26 files; `.github/`, `docs/`
(including `docs/launch-plan.md`), `skills/` (the agent skill,
distributed through the repo), and this RELEASE.md are excluded
via Cargo.toml `exclude`, while `tests/`, `examples/` (the mock
server the integration tests use), and `presets/` are included):

```text
.cargo_vcs_info.json
.gitignore
AGENTS.md
CHANGELOG.md
CONTRIBUTING.md
Cargo.lock
Cargo.toml
Cargo.toml.orig
GLOSSARY.md
LICENSE
README.md
SECURITY.md
SPEC.md
examples/mock_mcp_server.rs
presets/README.md
presets/filesystem-basic.toml
src/event.rs
src/main.rs
src/policy.rs
src/proxy.rs
src/review.rs
tests/enforce_mode.rs
tests/proxy_flow.rs
tests/review_mode.rs
tests/scaffold.rs
tests/watch_mode.rs
```

`cargo publish --dry-run --allow-dirty` — exit code 0, exact output:

```text
    Updating crates.io index
warning: manifest has no documentation, homepage or repository
  |
  = note: see https://doc.rust-lang.org/cargo/reference/manifest.html#package-metadata for more info
   Packaging mcp-lurk v0.1.0 (/home/hatch/workspace/mcp-lurk)
    Updating crates.io index
    Packaged 26 files, 317.1KiB (81.9KiB compressed)
   Verifying mcp-lurk v0.1.0 (/home/hatch/workspace/mcp-lurk)
   Compiling mcp-lurk v0.1.0 (/home/hatch/workspace/mcp-lurk/target/package/mcp-lurk-0.1.0)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 10.89s
   Uploading mcp-lurk v0.1.0 (/home/hatch/workspace/mcp-lurk)
warning: aborting upload due to dry run
```

The only warning is the missing repository/homepage/documentation
metadata — expected until the repo exists (step 2). Do not silence it
with a guessed URL. (That dry-run output is the stage-6 record at
version 0.1.0; re-running it now packages `0.1.0-beta.1`.)

## Checklist

### 1. Decisions before anything public

- [ ] **[DECISION: Dennis]** Which GitHub account/org hosts the repo
      (existing accounts include `dkhproject` / `dkhstudio` — pick
      deliberately; this is the project's public identity).
- [ ] **[DECISION: Dennis]** Repository name (presumably `mcp-lurk`)
      and visibility (public from day one, or private until CI is
      green — note private-repo Actions minutes and that
      private vulnerability reporting needs a public repo for
      SECURITY.md's flow).
- [ ] **[DECISION: Dennis]** crates.io account/owner for publishing,
      and whether to add co-owners later.
- [ ] Re-check that `mcp-lurk` is still free on crates.io right
      before publishing (it was free on 2026-12-20; that reserves
      nothing).

### 2. Create the repo and push

- [ ] Create the GitHub repo (no auto-generated README/LICENSE —
      this repo already has them).
- [ ] Commit stage 6 (and any audit-lane fixes), add the remote,
      push `main`.
- [ ] Fill in Cargo.toml `repository` with the real repo URL
      (**[DECISION: Dennis]** also `homepage`/`documentation` if
      wanted — `documentation` can point at docs.rs once published).
      Commit and push that as its own change.
- [ ] Enable GitHub private vulnerability reporting
      (Settings → Code security) so SECURITY.md's reporting path
      actually works.
- [ ] Badges go into the README only now, not before: until the
      repo, CI, and crate exist, badge URLs would point at
      nothing (or worse, at someone else's project), and a
      security tool does not ship broken trust signals. Once
      steps 2–4 are done, paste this under the README title,
      replacing `<owner>` with the real account, and check each
      badge renders the true state before committing:

      ```markdown
      [![CI](https://github.com/<owner>/mcp-lurk/actions/workflows/ci.yml/badge.svg)](https://github.com/<owner>/mcp-lurk/actions/workflows/ci.yml)
      [![crates.io](https://img.shields.io/crates/v/mcp-lurk.svg)](https://crates.io/crates/mcp-lurk)
      [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
      ```

      Three badges, no more. No downloads/stars badges: the
      numbers are small at launch and chasing them is exactly
      what the launch plan says not to do.
- [ ] Set the repo description to one sentence: "MCP security
      proxy: watch tool calls first, approve a least-privilege
      policy rule by rule, then block .env and other sensitive
      paths. Learn first, lock later." Set topics (full list and reasoning in
      `docs/discoverability.md`): `mcp`, `model-context-protocol`, `mcp-security`,
      `security`, `least-privilege`, `ai-agents`, `claude-code`,
      `cursor`, `rust`, `cli`, `developer-tools`.
      Set the website field only if there is a real page to point
      at (the crates.io page or docs.rs once published); leave it
      empty rather than guessing a URL.

### 3. First CI run, green everywhere or stop

- [ ] Confirm `.github/workflows/ci.yml` runs on push/PR and passes
      on ubuntu-latest, macos-latest, **and windows-latest**
      (fmt + clippy + test on each).
- [ ] If Windows is red: fix on a branch, keep the matrix leg
      required, and do not publish until it is green. Expect possible
      issues around path handling, process/signal lifecycle, and
      file permissions — none of that has run on real Windows yet.
- [ ] Optionally verify MSRV: run the three checks on Rust 1.88
      (locally via rustup or a temporary CI job) or consciously
      accept the unverified floor (blocker 4).
- [ ] Re-run `cargo publish --dry-run` on the clean tree (no
      `--allow-dirty`); the repository warning should now be gone.

### 4. Publish the beta to crates.io (secures the name)

- [ ] **[DECISION: Dennis]** Final go/no-go on publishing
      0.1.0-beta.1 as-is.
- [ ] `cargo login` with the chosen crates.io account, then
      `cargo publish` from the clean, CI-green commit. Publishing
      the prerelease secures the `mcp-lurk` name exactly like a
      stable release would.
- [ ] Verify the crates.io page: description, keywords, categories,
      README rendering, license, repository link.
- [ ] Smoke test from a clean environment:
      `cargo install mcp-lurk --version 0.1.0-beta.1` (crates.io
      does not select prereleases by default, so the explicit
      version is required), then `mcp-lurk --help` and a
      watch → review → enforce loop against a real MCP server.
- [ ] Update README install section (drop "not available yet")
      and CHANGELOG (date the 0.1.0-beta.1 entry).

### 5. Tag the beta and binary prerelease

- [ ] Only after steps 3–4: tag `v0.1.0-beta.1` on the published
      commit and push the tag. This triggers
      `.github/workflows/release.yml` (never run before — watch its
      first run closely). The workflow marks any tag containing a
      semver prerelease suffix (`-beta`, `-rc`, …) as a GitHub
      prerelease; stable tags are not marked.
- [ ] Verify the GitHub prerelease contains Linux/macOS (arm64 +
      x86_64) /Windows binaries plus `.sha256` files, is flagged
      as a prerelease, and that checksums verify. Fix the workflow
      if the first run exposes issues; never move a published tag —
      cut a new beta (`0.1.0-beta.2`) instead.
- [ ] Download one released binary and run the smoke test with it.

### 6. Promote to 0.1.0 stable (after beta feedback)

- [ ] CI green on Ubuntu, macOS, and Windows, plus at least the
      first real beta feedback triaged (bugs fixed or consciously
      deferred in the CHANGELOG).
- [ ] Bump version to `0.1.0`, move the CHANGELOG beta entry under
      a dated `## [0.1.0]` heading, drop the beta banner from the
      README, and switch install instructions to plain
      `cargo install mcp-lurk`.
- [ ] `cargo publish` the stable release, tag `v0.1.0`, push the
      tag (release workflow creates a normal, non-prerelease
      GitHub Release), and verify binaries/checksums as in step 5.

### 7. Launch material

- [ ] TODO(demo): record the brag video before posting anywhere.
      A 30 to 60 second real session (watch recording a `.env`
      read, review with `[y/N]`, enforce blocking it), cut in
      vertical and landscape versions, with the post text for
      each channel written at the same time. Embed the landscape
      cut or a GIF/asciinema from the same session in the README
      and delete the "not recorded yet" placeholder note there.
      Until this is done the README placeholder stays; no fake or
      staged screenshot.
- [ ] Research real complaints first (Reddit/X/YouTube, MCP
      security and `.env` permission threads, workaround
      keywords), and use that wording in launch copy. Method and
      rules: `docs/launch-plan.md`. No invented quotes.
- [ ] Run one grilling session on the launch decisions (first
      user, first channel) and log every "probably" assumption as
      a question to check with a real user.
- [ ] Upload a social preview image (repo Settings, Social
      preview): project name, tagline, and the watch/review/
      enforce loop in one glance. Check how it renders in a link
      preview before announcing anywhere. Ready-to-use Gemini
      prompts for the banner/social preview (1280x640), a square
      icon, and a 16:9 launch post image are in
      `docs/gemini-image-prompts.md` (shield-and-eye concept,
      `src/main.rs` allowed vs `.env` blocked); generate and
      proofread the text in the image before uploading. The main
      banner can also sit at the top of the README once it exists.
- [ ] Paste the drafts in `docs/good-first-issues/` as GitHub issues
      with `good first issue` + `preset` labels.
- [ ] Add one line about mcp-lurk to Dennis's GitHub profile
      README, using the same one-sentence description as the repo.
- [ ] **[DECISION: Dennis]** Community posts (where, and in whose
      voice). Drafts and channel order live in
      `docs/launch-plan.md` (excluded from the crate package).
      Claims must match README limitations: not a sandbox,
      Windows status as verified by then, free-text residue.
- [ ] **[DECISION: Dennis]** Any OSS-program application (the
      blueprint mentioned one; its program claims were unverified,
      so re-verify eligibility/terms from the program's own site
      before applying, and only after the repo is public with real
      history).

### 8. Launch and reach (ethical, feedback-first)

Full plan, post drafts, and tutorial ideas: `docs/launch-plan.md`.
The short version:

- Repo presentation: one-sentence description, topics from `docs/discoverability.md`, a real social preview image, and a
  website field only when a real page exists (step 2).
- The README must give a useful result in five minutes: real demo
  session, one-command install once published, a working MCP
  client config example, and troubleshooting for the first
  failures. Keep it that way as flags change.
- `skills/mcp-lurk/SKILL.md` ships in the repo so coding agents
  can discover and correctly use the tool. It is excluded from
  the crates.io package on purpose (distribution is via the
  repo); keep its install instructions in sync with the README
  at publish time. `AGENTS.md` remains the contributor file.
- Share where the tool is on topic, one channel at a time, after
  re-reading that channel's current self-promotion rules:
  Show HN, r/mcp, r/ClaudeAI, awesome-mcp style lists (only if
  their contribution rules are met), daily.dev (a real tutorial
  through its normal flow, not a link drop). Disclose in every
  post that Dennis is the author.
- Ask for technical feedback, never for stars. No buying,
  trading, or automating stars or upvotes, no sockpuppets, no
  upvote requests in private either.
- Measure installs (crates.io and release downloads), issues and
  preset PRs from other people, and qualitative feedback. Stars
  are a secondary signal, not the target.

## Explicitly not in this checklist

- No version bump beyond 0.1.0-beta.1 before the beta is out (and
  none beyond 0.1.0 until step 6's gates), no `cargo publish`
  before step 4's go/no-go, no tag before step 5, no guessed
  repository URL, and no
  preset for a server whose tool names have not been verified from
  primary sources.
