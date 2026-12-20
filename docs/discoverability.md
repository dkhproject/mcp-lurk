# Discoverability checklist for mcp-lurk

Internal planning doc. It lives in `docs/`, which Cargo.toml
excludes from the crates.io package, so none of this ships to
users. Nothing here has happened yet: no public repo, no publish,
no submissions. This file is the execution order for the day
RELEASE.md's gates are met, plus copy-paste text for each channel
so that day is just pasting.

One fact shapes every decision below: **mcp-lurk is not an MCP
server.** It exposes no tools of its own; it is a security proxy
that wraps a server the user already runs. Directories built for
servers will happily take the listing and then show users an
install button that produces a proxy with nothing behind it.
That is worse than not being listed. So each channel below is
marked **fits**, **fits with care**, or **skip for now**, with the
reason. When in doubt, the description always says "proxy" in
the first sentence.

Research checked 2026-12-20 against each site's own pages where
available. Directory rules change; re-read the submit page on
the day, before pasting anything.

## The one-sentence description (use everywhere, verbatim)

> MCP security proxy: watch tool calls first, approve a
> least-privilege policy rule by rule, then block .env and other
> sensitive paths. Learn first, lock later.

Short variant for 100-character fields (92 characters):

> MCP security proxy: watch tool calls, approve least-privilege
> rules, block .env access.

Tagline variant where only a few words fit:

> Learn first, lock later.

## Execution order after publish

Do these in order. Each step assumes the previous one worked:
repo public, CI green on Ubuntu/macOS/Windows, beta crate on
crates.io, `cargo install mcp-lurk --version 0.1.0-beta.1`
verified from a clean machine (crates.io does not select
prereleases by default), `v0.1.0-beta.1` prerelease binaries up
(RELEASE.md steps 1–5). Directory texts below say beta where a
version is mentioned; update them at 0.1.0 stable.

### 1. GitHub repo presentation (fits, highest impact)

GitHub search and topic pages are where developers actually
look first, and this costs ten minutes.

- [ ] Description: the one-sentence description above.
- [ ] Topics (11 of the 20 GitHub allows; lowercase, hyphens,
      each under 50 characters — GitHub's documented rules):
      `mcp`, `model-context-protocol`, `mcp-security`,
      `security`, `least-privilege`, `ai-agents`, `claude-code`,
      `cursor`, `rust`, `cli`, `developer-tools`.
      After setting them, open each topic page once; if a topic
      has no other repositories, drop it — an empty topic page
      finds nobody.
- [ ] Social preview: upload the clean 1280x640 banner
      (`mcp-lurk-banner-clean-1280x640.png`, kept outside the
      repo). This is the image every shared link shows.
- [ ] Website field: the crates.io page, once it exists. Not
      before.
- [ ] Pin the repo on Dennis's GitHub profile, and one line in
      the profile README with the same description.
- [ ] README badges: paste the three-badge snippet from
      RELEASE.md step 2 (CI, crates.io version, MIT) once the
      repo and crate are real, replacing `<owner>`, and verify
      each renders the true state. Deliberately not in the
      README before publish — the URLs would be fictional.
- [ ] README demo video: link the 50-second landscape demo
      (upload it to the GitHub release or attach it in an issue
      comment to get a hosted URL, then link that). Replace the
      "will be linked here at release" sentence in the README
      status block in the same commit that flips the install
      instructions to the published beta command.

### 2. crates.io metadata (fits, already set)

Already final in Cargo.toml; this step is only verification on
the live crate page.

- Keywords (crates.io allows at most 5, each at most 20
  characters — which is why `model-context-protocol` at 22
  characters is not among them):
  `mcp`, `mcp-security`, `security`, `proxy`, `least-privilege`.
- Categories: `command-line-utilities`, `development-tools`
  (both exact slugs from crates.io's fixed list).
- Description: "MCP security proxy: watch tool calls, approve a
  least-privilege policy, block .env and other sensitive paths".
- [ ] After publish, open the crate page and check description,
      keywords, categories, README rendering, and the repository
      link. Fix anything wrong in a patch release; metadata only
      changes with a new version.

### 3. awesome-mcp-servers (fits with care, high impact)

The big community list (punkpeye/awesome-mcp-servers). Its
scope is installable servers with a public GitHub repo, but it
already lists proxies and gateways, including security ones, so
a policy proxy is not out of place — as long as the entry says
what it is. Contribution rules from its CONTRIBUTING.md:
edit README.md, name linked to the repo, brief description,
correct category, alphabetical order within the category. The
legend: 🦀 Rust, 🏠 local service, 🍎 macOS, 🪟 Windows,
🐧 Linux. Only claim the OS badges CI has actually proven.

Category: **🔒 Security**. Draft entry (replace `<owner>` with
the real account; insert alphabetically by repo name):

```markdown
- [<owner>/mcp-lurk](https://github.com/<owner>/mcp-lurk) 🦀 🏠 🍎 🪟 🐧 - MCP security proxy: watches a local server's tool calls, turns them into [y/N] least-privilege policy proposals, then enforces the approved policy and blocks sensitive paths like `.env`. Beta: `cargo install mcp-lurk --version 0.1.0-beta.1`
```

Draft PR description:

> Adds mcp-lurk to the Security section. Disclosure: I am the
> author. It is not an MCP server itself; it is a stdio proxy
> that wraps a local server, records its `tools/call` traffic in
> watch mode, proposes least-privilege rules for approval one
> by one (`mcp-lurk review`), and then blocks anything outside
> the approved policy in enforce mode, including `.env`, `.ssh/`
> and `*.pem`. MIT, Rust, currently a beta installable with
> `cargo install mcp-lurk --version 0.1.0-beta.1`, CI on
> Ubuntu/macOS/Windows.
> Happy to move it to another section if Security is the wrong
> home for a proxy.

If the maintainers say proxies do not belong, accept it and move
on; do not argue or resubmit under a different description.

### 4. Glama (fits with care)

Glama (glama.ai/mcp/servers) indexes open-source MCP servers
from GitHub: "Add MCP Server" takes the repository URL, a
display name, and a short description, then runs automated
checks (license, security scan, health test). The health test
is the risk for mcp-lurk: run alone, the proxy has no tools to
list, so it may score badly or fail indexing. Worth one attempt
with an honest description; if the listing ends up misleading
or broken, claim it and fix the text, or leave it unclaimed
rather than advertising a broken install.

- Display name: `mcp-lurk`
- Short description: the 92-character variant above.
- Claiming is free and self-serve via the linked GitHub
  account; for an organization repo, commit a `glama.json` to
  the repo root naming the maintainer:

```json
{ "$schema": "https://glama.ai/mcp/schemas/glama.json", "maintainers": ["<github-username>"] }
```

(Re-check that schema URL on Glama's FAQ page before committing
the file; do not guess it into the repo.)

### 5. Official MCP Registry (skip for now — read this first)

The official registry (registry.modelcontextprotocol.io, still
in preview) now supports Cargo packages: `server.json` with
`"registryType": "cargo"`, published with the `mcp-publisher`
CLI after GitHub authentication, namespace
`io.github.<username>/mcp-lurk`, description capped at 100
characters, ownership proven by a visible `mcp-name:` line in
the crate README (crates.io strips HTML comments, so the token
must be visible text). Aggregators read this registry — Glama
syncs from it hourly and PulseMCP says it will import from it
when submissions reopen — so one publish here feeds several
directories. That is exactly why it is tempting, and exactly
why it needs care:

- The registry describes **servers clients can install**. A
  client that installs mcp-lurk from a registry entry gets a
  proxy with no wrapped server and no tools. Unless the entry's
  runtime arguments can honestly express "the user must supply
  the server command after `--`" and a real client install flow
  is tested end to end, publishing here would mislead users of
  a security tool. Do not do it for the backlinks.
- Revisit only if (a) the registry grows a category for
  proxies/middleware, or (b) a tested `server.json` with
  required runtime arguments makes the wrapped-server
  requirement impossible to miss. If that day comes, the
  description is the 92-character variant and the name is
  `io.github.<username>/mcp-lurk`.

Draft `server.json` for that future day — **do not publish
as-is**; it is a starting point for the test in (b):

```json
{
  "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
  "name": "io.github.<username>/mcp-lurk",
  "title": "mcp-lurk",
  "description": "MCP security proxy: watch tool calls, approve least-privilege rules, block .env access.",
  "version": "0.1.0-beta.1",
  "repository": { "url": "https://github.com/<username>/mcp-lurk", "source": "github" },
  "packages": [
    {
      "registryType": "cargo",
      "identifier": "mcp-lurk",
      "version": "0.1.0-beta.1",
      "transport": { "type": "stdio" }
    }
  ]
}
```

### 6. PulseMCP (skip — submissions paused)

PulseMCP's submit page says new submissions and listing edits
are paused while they rework ingestion, with no reopen date,
and tells publishers to use the official registry instead,
which it will import from later. Nothing to do here until that
changes; re-check pulsemcp.com/submit during launch week.

### 7. Smithery (skip for now)

Smithery lists remote servers by public Streamable HTTP URL, or
local servers as MCPB bundles. mcp-lurk has no hosted endpoint,
and an MCPB bundle of a proxy has the same problem as the
official registry: the bundle alone wraps nothing. The old
`smithery.yaml` flow is gone; do not add one. Revisit only
alongside the registry decision in step 5.

### 8. mcp.so (optional, paid — Dennis's call)

mcp.so/submit takes a repository URL under types MCP Server /
Remote Server / MCP Client / AI Agent. As of the last checks in
late 2026 the free route appears gone and listing is a one-time
$39 paid submission (instant publish, verified badge, featured
placement). That is real money for a directory listing of a
free tool with no users yet. Recommendation: skip at launch;
reconsider only if installs show people are finding tools this
way. If Dennis decides to pay, use type MCP Server, name
`mcp-lurk`, tagline "Learn first, lock later.", description the
one-sentence variant, category developer-tools, tags
`mcp, security, proxy, least-privilege, rust`.

### 9. cursor.directory (fits with care, low cost)

Community directory for Cursor users (not Cursor's official
store). Submission is a signed-in web form
(cursor.directory/mcp/new, or the plugins form) with name,
description (10–500 characters), logo, and a link to install
instructions. It also lists skills, and this repo ships
`skills/mcp-lurk/SKILL.md`, which may be the more honest
listing: a skill that teaches an agent to wrap a server with
mcp-lurk, rather than a "server" that is not one.

Draft fields:

- Name: `mcp-lurk`
- Description: `MCP security proxy for local servers: watch tool calls first, approve a least-privilege policy rule by rule, then block .env, .ssh and other sensitive paths before they reach the server. Works with any stdio MCP client, including Cursor.`
- Install instructions link: the GitHub repo README.
- Logo: the square icon (`mcp-lurk-icon-clean-1024.png`).

### 10. Cline MCP Marketplace (defer until there is traction)

Submission is a GitHub issue in cline/mcp-marketplace with the
repo URL, a 400x400 PNG logo, and a reason for addition, plus
confirming Cline can set the thing up from the README alone
(an optional `llms-install.md` can help). Their approval weighs
community adoption, maintainer credibility, and project
maturity — all weak on day one, and "set up the server" is the
wrong frame for a proxy. Defer. When revisited: resize the
icon to 400x400, write `llms-install.md` that wraps an existing
server entry rather than installing a new server, and use this
reason text:

> mcp-lurk is a security proxy Cline users put in front of a
> local MCP server they already run. Watch mode records the
> server's tool calls, `mcp-lurk review` proposes
> least-privilege rules for approval one by one, and enforce
> mode blocks sensitive paths like `.env` before they reach the
> server. I am the author; it is MIT and currently a beta
> (0.1.0-beta.1).

### 11. awesome-rust (fits, low effort)

rust-unofficial/awesome-rust, Applications → Security tools.
Alphabetical, one line, crates.io badge style like its
neighbours. Draft entry:

```markdown
- [<owner>/mcp-lurk](https://github.com/<owner>/mcp-lurk) — MCP security proxy: watches a local MCP server's tool calls, proposes least-privilege rules for approval, then blocks sensitive paths like `.env`. [](https://crates.io/crates/mcp-lurk)
```

Check the list's CONTRIBUTING.md on the day; awesome lists
often want the project to be a bit established first, so this
may land better a few weeks after launch than on day one.

### 12. Communities (already planned — do not duplicate)

Show HN, r/mcp, tutorials, and the complaint-research step live
in `docs/launch-plan.md` with full drafts. This file only adds
the directories and metadata above. One channel at a time,
disclose authorship, ask for technical feedback, never for
stars — same ground rules as the launch plan.

## What "easy to find" realistically means here

Ranked by expected impact for a niche security proxy:

1. GitHub description + topics + social preview + README first
   paragraph (search terms people type: "MCP security",
   "block .env", "least privilege", "Claude Code", "Cursor" —
   all now in the README's opening).
2. awesome-mcp-servers Security section (where MCP users
   browse) and the Show HN / r/mcp posts in the launch plan.
3. crates.io keywords and categories (Rust users searching
   `mcp` or `mcp-security`).
4. Glama and cursor.directory listings (cheap, some risk of a
   confusing listing — monitor after submitting).
5. Everything else only when its fit problem is solved or
   traction justifies it. A directory listing that installs a
   broken thing costs more trust than it buys reach, especially
   for a security tool.

## Sources checked 2026-12-20

- Official MCP Registry package types (Cargo support,
  `mcp-name:` README token, crates.io comment stripping):
  https://modelcontextprotocol.io/registry/package-types
- Official MCP Registry quickstart (preview status, 100-char
  description, mcp-publisher flow):
  https://modelcontextprotocol.io/registry/quickstart
- Glama FAQ (Add MCP Server flow, automated checks, hourly
  sync from the official registry, claiming):
  https://glama.ai/mcp/faq
- PulseMCP submit page status (paused, use the official
  registry): https://www.pulsemcp.com/submit
- awesome-mcp-servers (scope, legend, Security category,
  contribution format): https://github.com/punkpeye/awesome-mcp-servers
- Cline MCP Marketplace submission and approval criteria:
  https://github.com/cline/mcp-marketplace
- cursor.directory submission form fields:
  https://github.com/PatrickSys/cursor.directory
- GitHub topics rules (max 20, lowercase/hyphens, 50 chars):
  https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/classifying-your-repository-with-topics
- crates.io keyword/category limits (max 5 each, keyword max
  20 chars, fixed category slugs): Cargo manifest reference,
  https://doc.rust-lang.org/cargo/reference/manifest.html
- mcp.so submit flow and paid tier: https://mcp.so/submit
  (free route could not be confirmed; re-check before paying
  anything)
- Smithery publish paths (remote URL or MCPB bundle):
  https://smithery.ai/new
