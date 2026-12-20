# Launch plan for mcp-lurk

Internal planning doc. It lives in `docs/`, which Cargo.toml
excludes from the crates.io package, so none of this ships to
users. Nothing here has happened yet: no public repo, no publish,
no posts. RELEASE.md is the gate. The first release is a beta
(0.1.0-beta.1): repo public, CI green on all three OSes
including Windows, beta crate published, prerelease tag out
(RELEASE.md steps 1 to 5). This plan only starts once that beta
is actually installable; 0.1.0 stable follows after beta
feedback (RELEASE.md step 6), and the launch window below can
run against the beta as long as every post says beta plainly.

Ground rules for everything below:

- Ask for technical feedback, not stars. Never buy, trade, or
  automate stars, upvotes, or comments. No sockpuppets, no
  "star for star", no asking friends to upvote a post.
- Disclose that Dennis made the tool, in every post, in the first
  lines. No pretending to have found it.
- Claims match the README limits: not an OS sandbox, free-text
  arguments are not path-scanned, stdio only, Windows status as
  verified at launch time. No invented users, downloads, or
  benchmarks.
- One channel at a time, with time to answer comments properly.
  A post nobody replies to is worse than no post. That means
  concentrated, not simultaneous: the launch posts land inside
  one short window (see Launch sequence), but each still gets
  its own day and Dennis present in the thread.

## Where these ideas came from

Sources, kept separate on purpose:

1. A daily.dev guide to getting GitHub stars and reach, which
   Dennis asked to apply legitimately. The parts used here: a
   README that gives a useful result in the first five minutes, a
   real demo, honest install instructions, maintained-project
   signals (CONTRIBUTING, CHANGELOG, good first issues), and
   sharing in communities where the tool is actually on topic.
2. A YouTube video titled "8 GitHub Repos To Go Viral and Make
   Money" (Greg Isenberg). **The transcript was not accessible,
   so nothing below quotes or paraphrases the video.** The next
   two points are my own inference from the title and the general
   topic, written down as inference, not as the video's advice:
   - *Inference:* agent skills are a discovery channel. People
     find tools because their coding agent knows about them, so
     shipping `skills/mcp-lurk/SKILL.md` in the repo may matter as
     much as the README. That file now exists; AGENTS.md stays
     the contributor-facing file.
   - *Inference:* a sharp, specific problem plus a demo that is
     easy to share travels further than a feature list. For
     mcp-lurk that problem is "your filesystem MCP server can read
     your `.env`", and the shareable demo is the watch, review,
     enforce session in the README.
   - *Inference:* open-source monetization exists, but it is a
     long-term option, not a launch goal. See the last section.
3. A summary of that same video that Dennis uploaded later. It
   covered five projects and three AI skills, not star tactics.
   Four ideas from it fit mcp-lurk and are in this plan: a short
   brag video as the main launch asset, researching real user
   complaints before promoting, a free tool that shows a result
   before asking for anything, and grilling the launch decisions
   before committing to them. The rest did not fit this project
   and was left out on purpose.
4. A freeCodeCamp article on how ToolJet got 4.5K+ GitHub stars
   in six months (2022), which Dennis asked to learn from.
   ToolJet was a funded team with a product people could click
   around in; mcp-lurk is one person and a CLI, so the scale
   tactics do not transfer, but several mechanics do and are
   folded in below: badges once they are true (RELEASE.md),
   serious docs, a public roadmap (ROADMAP.md), concentrating
   launch activity into a short window instead of dripping it
   out, cross-posting a problem-first tutorial, an active X
   presence, labels that contributor indexes scan for, and
   answering all feedback including the negative kind. Two
   parts were deliberately not taken: a separate docs portal
   and a Discord/Slack community. Reasons are in their own
   sections below.

## Before launch day

- [ ] Repo public, description and topics set (RELEASE.md has the
      exact text), social preview image uploaded. Visual assets:
      generate them from `docs/gemini-image-prompts.md` (banner /
      social preview 1280x640, square icon, 16:9 launch post;
      shield-and-eye, terminal with `src/main.rs` allowed and
      `.env` blocked, tagline "Learn first, lock later.").
      Proofread any text the generator renders before using it;
      the banner doubles as the README header image.
- [ ] Brag video recorded first, before any post goes out. This
      is the main launch asset, not an afterthought: a 30 to 60
      second screen recording of the real loop, watch recording a
      `.env` read, review asking `[y/N]`, enforce blocking the
      same read with -32001. Cut two versions from the same take,
      vertical for short-form feeds and landscape for the README
      and Show HN. Write the post text for each channel at the
      same time, while the demo is fresh, so posting day is just
      posting. A GIF or asciinema cast for the README can come
      from the same session. Until the recording exists, the
      README says plainly that it is not recorded yet. No fake
      screenshots, no staged terminal output.
- [ ] `cargo install mcp-lurk --version 0.1.0-beta.1` tested
      from a clean environment (crates.io does not select
      prereleases by default), and the README install section
      updated to match reality.
- [ ] Good-first-issue drafts in `docs/good-first-issues/` pasted
      as real issues with `good first issue` and `preset` labels.
- [ ] `skills/mcp-lurk/SKILL.md` checked against the published
      install command, so an agent following it does not tell
      users to build from source after publish.
- [ ] Dennis's GitHub profile README mentions mcp-lurk in one
      line, with the same one-sentence description as the repo.
- [ ] Labels created before the first issue is pasted:
      `good first issue`, `help wanted`, `preset`, `security`,
      plus the defaults worth keeping (`bug`, `enhancement`,
      `documentation`, `question`). The exact `good first issue`
      label matters beyond GitHub: indexes like
      goodfirstissue.dev scan public repos for it (and
      `help wanted`), so a renamed or missing label is
      invisible to first-time contributors browsing there.
      Only label an issue `good first issue` if it is genuinely
      scoped for a newcomer; the preset drafts qualify because
      they need no Rust.
- [ ] GitHub Discussions enabled on the repo (announcements +
      Q&A categories are enough). This is the community home
      until there are real users; see the Discord/Slack note
      below.
- [ ] X profile ready: bio links the repo once it is public,
      pinned post is the demo video with the one-sentence
      description. Prepared in advance so launch day is not
      spent editing profiles.

## Research before promoting

Do this before writing final post copy, not after. The point is
to hear how people describe the problem in their own words, then
use that language instead of inventing marketing phrasing.

- Search Reddit, X, and YouTube for complaints about MCP server
  security, `.env` exposure, and permission prompts. Workaround
  language finds the sharpest threads: "I export it", "does
  anyone know a workaround", "is there a way to stop it reading",
  each combined with MCP, filesystem server, or Claude Code.
- Save links and exact phrases with dates in a research note.
  Quote only what a real person actually wrote, with the source
  attached. If a complaint does not exist, do not write copy as
  if it does.
- Where a thread is still active and the community rules allow
  it, reply as the maintainer, disclose that plainly, answer the
  actual question first, and mention mcp-lurk only if it solves
  the thing being asked. No drive-by links in old threads.
- Feed the real wording back into the README hook and the launch
  drafts below. If users say "it read my .env" and the README
  says "least-privilege policy enforcement", the README is wrong.

This is a research step for launch week. Nothing here authorizes
posting or messaging anyone before the release gates in
RELEASE.md are met.

## Grill the launch decisions first

Before launch day, run one grilling session (the `grilling`
skill already in the workspace) on the launch itself, and write
down the answers:

- Who is the first user, exactly? One named kind of person with
  one named setup, not "developers using MCP".
- Which single channel goes first, and what would make us stop
  and fix something instead of posting to the next channel?
- Every assumption that comes out with "probably" or "maybe"
  attached gets logged as an open question to check with a real
  user, not treated as a fact in copy.

If the grilling session cannot name the first user, the research
step above is not done yet.

## Launch sequence

Concentrate, do not drip. GitHub Trending and every other
discovery surface reward a burst of genuine activity —
visitors, stars, issues, first contributions — inside a short
window, and punish nothing for being quiet afterwards. The
same posts spread over six weeks each land alone and die
alone. So the sequence below runs inside roughly one week,
with everything (drafts, video, labels, directory texts from
`docs/discoverability.md`) prepared before Day 0. Concentrated
still does not mean simultaneous: one channel per day, Dennis
present in each thread, and a hard stop rule — if Day 1
surfaces a real bug or bypass, fix it before posting anywhere
else, even if that breaks the window. A broken first impression
concentrated is worse than a quiet launch.

1. **Day 0, quiet beta release.** Publish the beta, push the
   `v0.1.0-beta.1` tag, verify the prerelease binaries and
   checksums, install from crates.io on a clean
   machine, run the README demo exactly as written. Repo
   presentation, badges, labels, Discussions, good-first-issues,
   and the X profile all go live today (checklists in
   RELEASE.md and `docs/discoverability.md`), but nothing is
   announced yet. Fix anything that breaks before telling
   anyone.
2. **Day 1, Show HN.** Post the draft below with the brag video
   linked. Stay in the thread
   for the first few hours and answer every technical comment,
   including the critical ones. If someone finds a bypass, that
   is a SECURITY.md report, not a comment fight.
3. **Day 2, X post + directories.** The demo video on X with
   the one-sentence description and the repo link, and the
   directory submissions from `docs/discoverability.md`
   (awesome-mcp-servers PR, Glama, cursor.directory) the same
   day, so anyone arriving from any of them finds the others
   already there. No engagement bait, no thread of hype; one
   honest post, then reply to whoever shows up.
4. **Day 3, one Reddit post.** Pick the subreddit whose
   current rules fit best after re-reading them that week
   (r/mcp if self-promotion with disclosure is allowed, otherwise
   the draft waits). Do not post the same text to several
   subreddits on the same day.
5. **Day 4–5, tutorial cross-post.** Publish tutorial 1 below
   (the `.env` one) on dev.to with a canonical link, then
   cross-post to Hashnode (and freeCodeCamp/HackerNoon only if
   their current submission flow fits a problem-first tutorial,
   not a product announcement). Title it after the problem,
   not the product: "Why your MCP filesystem server can read
   your .env" beats "Introducing mcp-lurk". Link the repo once,
   at the point where the reader needs the tool. Share it where
   tutorials are welcome, including daily.dev through its
   normal flow.
6. **Ongoing.** Answer issues fast, merge preset PRs with thanks,
   cut patch releases for fixes, and write a short changelog
   entry each time. Maintained signals beat launch spikes, and
   they are what the next window (a 0.2 release, a preset pack)
   gets concentrated around.

Channel notes, to re-check against each site's current rules
before posting, because they change:

- **Show HN:** the tool must be something people can try, the
  title says what it is, and the first comment is Dennis
  explaining why he built it and where it falls short. No
  upvote requests anywhere, including private chats.
- **Reddit (r/mcp, r/ClaudeAI):** read the subreddit rules and
  recent self-promo posts first. Disclose authorship, lead with
  the problem and the demo, and do not repost if it sinks.
- **daily.dev:** only through its normal submission flow, and
  only for a real article (a tutorial), not a repo link drop.
- **X / social:** Dennis already has an account
  (@denniskumarah); the repo link goes in the bio and the demo
  video is the pinned post. The launch post is the video, the
  one-sentence description, and one honest sentence about
  limits. After launch, the useful X habit is not posting
  about mcp-lurk more, it is joining MCP-security discussions
  as a participant: answer the question first, disclose
  authorship when the tool is relevant, link only when it
  solves the thing being asked. No engagement bait, no
  follow-for-follow, no star asks.
- **Product Hunt:** an option, not a default. PH skews toward
  products with a UI and a signup; a CLI security proxy is a
  weak fit, and a quiet PH launch costs a day of attention
  that Show HN or r/mcp would use better. Only consider it
  later, if there is a visual hook (the demo video helps) and
  real users who would genuinely comment. If it happens: same
  rules as everywhere — maker disclosure, ask for feedback,
  no upvote requests, no launch-day brigading. Never let PH
  timing dictate the release date.

## Docs: no portal, on purpose

ToolJet's docs portal outdrew their website, and the lesson
("documentation is a discovery surface") is real. The portal
itself does not transfer: mcp-lurk is one binary with two
subcommands, and a separate docs site would be a second thing
to keep true, for an audience that reads READMEs. The
equivalent investment here is in-repo and already mostly done:
a README with a five-minute working demo, per-client config
notes, an architecture diagram, troubleshooting for first
failures, SPEC.md for the exact semantics, CONTRIBUTING.md
with per-OS dev setup, presets with safety rules, and now
ROADMAP.md. GitHub renders all of it, search engines index
all of it, and none of it can drift from the code in the same
commit. Revisit only if the config surface grows enough that
the README stops being scannable — that is a good problem,
and it has not happened.

## Community home: Discussions first, Discord later

ToolJet ran Discord/Slack; for mcp-lurk today that would be an
empty room Dennis has to moderate, and an empty Discord reads
as a dead project. GitHub Discussions is the community home
for now: it sits next to the issues, needs no separate
account, and threads stay searchable for the next person with
the same question. Open a Discord or Slack only when
Discussions shows sustained conversation that outgrows
threads — real users asking each other things, not Dennis
talking to himself. The maintainer commitment that actually
matters at this size is in CONTRIBUTING.md: every issue and
PR gets a reply, including critical feedback, and preset PRs
get a real safety review.

## Draft: Show HN

Title: `Show HN: mcp-lurk – watch your MCP server first, then enforce a policy you approved`

First comment (post immediately after submitting):

> I made mcp-lurk because I kept connecting filesystem MCP
> servers to coding agents and realizing the server could read
> things like `.env` in the project, and I had no practical way
> to write least-privilege rules by hand. Writing them from
> scratch is tedious, so I skipped it, which is the actual
> problem.
>
> mcp-lurk is a small Rust stdio proxy. You run it in watch mode
> while you work normally. It blocks nothing, but records each
> `tools/call` (metadata only, secret values redacted) and flags
> calls that enforce mode would block. Then `mcp-lurk review`
> turns the log into `[y/N]` proposals, one at a time, defaulting
> to No. It never proposes broader access than what was observed
> and never proposes allowing a sensitive path. After that,
> enforce mode blocks anything outside the approved policy with
> JSON-RPC error -32001.
>
> Honest limits: this is not an OS sandbox. It can only judge
> arguments it recognizes, free-text arguments like `content` or
> `query` are not path-scanned, and it speaks stdio only. It is
> a seatbelt for servers you mostly trust, not containment for
> servers you do not.
>
> It is a beta (0.1.0-beta.1, MIT) and I am the only user I know
> of, so what I want most is technical feedback: where would this
> break in your setup, which MCP servers should have presets
> first, and are the review prompts clear about what they allow?
> Repo: <repo URL>. Install:
> `cargo install mcp-lurk --version 0.1.0-beta.1`.

Before posting, update the version, the Windows status, and the
install line to whatever is true that day. If Windows CI is not
green, say so in the comment.

## Draft: Reddit (r/mcp)

Title: `I built a proxy that watches an MCP server first, then enforces a policy you approve rule by rule`

> I am the author. This is my own open-source
> tool (MIT), and I am posting because I want feedback from
> people who run MCP servers, not because it is popular. It is
> not. It is a 0.1.0-beta.1 beta.
>
> The itch: my filesystem MCP server could read `.env` in the
> project it served. I could have written a strict policy by
> hand, but I never did, because guessing every path an agent
> legitimately needs is miserable.
>
> So mcp-lurk sits between the client and the server as a stdio
> proxy. Watch mode records real `tools/call` traffic and flags
> what would be blocked. `mcp-lurk review` asks `[y/N]` about
> each observed access, defaulting to No, never proposing more
> than was observed and never proposing a sensitive path.
> Enforce mode then blocks everything else with error -32001.
> The README has a five-minute demo against a mock server if you
> want to see the loop without wiring up a client.
>
> Limits, so nobody has to dig for them: not a sandbox, stdio
> only, free-text arguments (`query`, `content`) are not
> path-scanned, one policy per server.
>
> Questions I would genuinely like answered: which servers do
> you run that should have a preset first, and does the review
> step ask about the right things? Repo: <repo URL>

Adjust the subreddit, title, and any rule-specific formatting
after reading that subreddit's current rules. Do not cross-post
the identical text.

## Tutorial ideas

Each one teaches something real first and mentions mcp-lurk where
it earns its place. No tutorial claims users or results that do
not exist; examples come from the mock server or Dennis's own
setup, labeled as such.

1. **"Why your MCP filesystem server can read .env"**
   Show a filesystem server answering a `read_file` call for
   `.env`, explain why rooting a server at a project does not
   protect secrets inside that project, then show watch mode
   flagging the call and enforce mode blocking it. End with what
   this does not fix (a malicious server, free-text arguments).
2. **"Learn first, lock later: generating least-privilege MCP
   policies from real usage"**
   The workflow argument: hand-written policies fail because
   nobody knows the real access pattern up front. Walk through a
   week of watch logs, the review prompts, and the resulting
   short policy file, including proposals that were rejected.
3. **"Fail closed at the proxy: path tricks an MCP policy has to
   survive"**
   A technical piece on `../` traversal, symlinks, case tricks,
   Windows trailing dots and alternate data streams, duplicate
   JSON keys, and path-like values hiding under unrecognised
   argument names, with the test cases from this repo as
   examples. This one is aimed at people building similar tools,
   and it invites the most useful kind of scrutiny.

## Metrics worth tracking

Stars are a weak signal and easy to obsess over. Track these
instead, roughly weekly, in a plain note:

- crates.io downloads and, better, GitHub release binary
  downloads. Installs mean someone tried it.
- Issues opened by people who are not Dennis, and how many are
  real usage reports versus drive-by comments.
- Preset requests and preset PRs. A preset PR means someone ran
  a server through the loop and cared enough to contribute.
- Qualitative feedback: quotes from threads about where the tool
  broke or confused people. That list drives the roadmap.
- Skill installs or mentions, if any index reports them.
- Stars, recorded last, as a secondary signal only. No target
  number, and no tactics aimed at the number itself.

## A free tool as a door in (post-v0.1.0 option)

One option after 0.1.0 is out and stable, not part of the launch
and not promised anywhere in the README: a small free checker
that gives a result before asking for anything. The obvious
shape for mcp-lurk is a static "check your MCP config" page.
Paste a client config, get back which servers run unwrapped,
which paths look over-broad, and a starter policy or preset
suggestion. The result shows first. No email gate, no star ask
in front of it.

Two constraints if this ever gets built. It must run entirely in
the browser, because people will paste configs containing tokens
and a server that receives those is a liability, not a lead
magnet. And it must say so on the page, in plain words, with a
warning to strip secrets before pasting anyway. Ready-made
presets are the cheaper version of the same idea and already
exist in `presets/`.

## Monetization: long-term options only

The core tool is MIT and free, and the README promises nothing
about paid anything. If the project ever gets real users, the
options people usually consider are GitHub Sponsors or similar
support, paid support for teams, premium preset packs, or a
hosted policy service. None of that is planned, priced, or
promised. It only becomes a conversation if installs and
feedback show sustained use, and any paid layer would have to
leave the free core fully usable. Launch decisions should not be
shaped by this section.
