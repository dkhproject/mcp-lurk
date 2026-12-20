//! Interactive review: observed events in, `policy.toml` out.
//!
//! Stage 5 (SPEC.md section 4.6): group events per (server, tool,
//! observed directory), propose rules no broader than what was
//! observed, never propose allowing a sensitive path, confirm each
//! rule individually with a `[y/N]` prompt whose safe default is
//! No, skip corrupt event lines with a summary warning on stderr,
//! and write a valid policy file atomically.
//!
//! This is a human terminal command, not the proxy: prompts and
//! summaries go to stdout, warnings to stderr. The proxy paths
//! (`proxy.rs`, `event.rs`, `policy.rs`) still never write to
//! stdout (AGENTS.md stdout rule, review exception).

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde_json::Value;

use crate::policy::{
    DEFAULT_SENSITIVE_DENY, Policy, PolicyDocument, RuleDocument, SensitiveMatcher, normalize_path,
    strip_windows_verbatim,
};

/// One valid `events.jsonl` record, reduced to what review needs.
#[derive(Debug, Clone)]
struct ObservedEvent {
    server: String,
    tool: String,
    paths: Vec<String>,
    sensitive: bool,
    decision_deny: bool,
    would_deny_reason: Option<String>,
    reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProposalKind {
    /// Allow one path pattern (directory `/**` or exact file).
    AllowPath {
        pattern: String,
        /// Directory the pattern opens, for labelling; `None` for
        /// an exact-file proposal.
        directory: Option<String>,
        absolute: bool,
    },
    /// Allow the tool with any arguments.
    ToolOnly,
    /// Deny rule from a preset (outright when `pattern` is None).
    Deny {
        pattern: Option<String>,
        reason: Option<String>,
    },
}

#[derive(Debug, Clone)]
struct Proposal {
    tool: String,
    kind: ProposalKind,
    observed_calls: usize,
    previously_denied: usize,
    from_preset: bool,
    examples: Vec<String>,
}

impl Proposal {
    fn sort_key(&self) -> (String, String) {
        let pattern = match &self.kind {
            ProposalKind::AllowPath { pattern, .. } => pattern.clone(),
            ProposalKind::ToolOnly => String::new(),
            ProposalKind::Deny { pattern, .. } => pattern.clone().unwrap_or_default(),
        };
        (self.tool.clone(), pattern)
    }

    fn merge_key(&self) -> String {
        match &self.kind {
            ProposalKind::AllowPath { pattern, .. } => {
                format!("allow-path\0{}\0{pattern}", self.tool)
            }
            ProposalKind::ToolOnly => format!("tool-only\0{}", self.tool),
            ProposalKind::Deny { pattern, .. } => {
                format!("deny\0{}\0{}", self.tool, pattern.as_deref().unwrap_or(""))
            }
        }
    }
}

#[derive(Debug, Default)]
struct ReviewPlan {
    proposals: Vec<Proposal>,
    /// (tool, display path, pattern) -> (calls, previously denied)
    sensitive: BTreeMap<(String, String, String), (usize, usize)>,
    /// (tool, reason) -> calls that produced no allow proposal
    warnings: BTreeMap<(String, String), usize>,
    /// Proposals already present in the existing policy.
    already_present: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Yes,
    No,
    Quit,
}

/// Only an explicit `y` / `yes` agrees; `q` / `quit` cancels the
/// whole review; Enter, EOF, and anything else mean No. There is
/// deliberately no "yes to all" (SPEC.md section 4.6).
fn parse_answer(line: Option<&str>) -> Answer {
    match line.map(|l| l.trim().to_ascii_lowercase()).as_deref() {
        Some("y" | "yes") => Answer::Yes,
        Some("q" | "quit") => Answer::Quit,
        _ => Answer::No,
    }
}

/// Entry point from `main`: real stdin/stdout.
pub fn run_review(
    log_path: &Path,
    policy_path: &Path,
    preset_path: Option<&Path>,
    server: Option<&str>,
    base: &Path,
) -> Result<i32> {
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    run_review_with_io(
        log_path,
        policy_path,
        preset_path,
        server,
        base,
        &mut input,
        &mut output,
    )
}

#[allow(clippy::too_many_arguments)]
fn run_review_with_io(
    log_path: &Path,
    policy_path: &Path,
    preset_path: Option<&Path>,
    server: Option<&str>,
    base: &Path,
    input: &mut dyn BufRead,
    output: &mut dyn Write,
) -> Result<i32> {
    if same_path(log_path, policy_path) {
        anyhow::bail!(
            "--log and --policy point at the same file ({}); refusing to overwrite the event log",
            log_path.display()
        );
    }

    // Preset and existing policy are validated before any prompt:
    // a broken preset must fail fast, never halfway through.
    let preset = match preset_path {
        Some(path) => Some(
            Policy::load_document(path, base)
                .with_context(|| format!("invalid preset {}", path.display()))?
                .1,
        ),
        None => None,
    };
    if let Some(preset) = &preset
        && preset.default_allow
    {
        diag!(
            "mcp-lurk: note: preset sets default_action = \"allow\"; \
             review always generates default_action = \"deny\""
        );
    }
    let existing = load_existing_policy(policy_path, base)?;

    let (events, corrupt) = read_events(log_path)?;
    if corrupt > 0 {
        diag!(
            "mcp-lurk: warning: skipped {corrupt} corrupt/invalid line(s) in {}",
            log_path.display()
        );
    }
    if events.is_empty() {
        anyhow::bail!(
            "no valid tool-call events in {}; run with --mode watch first, \
             use your MCP server for a while, then run `mcp-lurk review` again",
            log_path.display()
        );
    }

    let servers: Vec<String> = events
        .iter()
        .map(|e| e.server.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let selected_server = match server {
        Some(name) => {
            if !servers.iter().any(|s| s == name) {
                anyhow::bail!(
                    "server `{name}` not found in {}; servers present: {}",
                    log_path.display(),
                    servers
                        .iter()
                        .map(|s| safe(s))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            name.to_string()
        }
        None if servers.len() == 1 => servers[0].clone(),
        None => {
            anyhow::bail!(
                "{} contains events for {} servers ({}); a policy covers one \
                 server, so re-run with --server <name> to choose explicitly",
                log_path.display(),
                servers.len(),
                servers
                    .iter()
                    .map(|s| safe(s))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
    };
    if let Some(existing) = &existing
        && let Some(existing_server) = &existing.server
        && existing_server != &selected_server
    {
        anyhow::bail!(
            "existing policy {} was written for server `{}`, \
             not `{}`; refusing to mix rules across servers \
             (pass a different --policy)",
            policy_path.display(),
            safe(existing_server),
            safe(&selected_server)
        );
    }
    if let Some(preset) = &preset
        && let Some(preset_server) = &preset.server
        && preset_server != &selected_server
    {
        diag!(
            "mcp-lurk: note: preset was written for server `{}`, \
             this review is for `{}`; preset rules are still \
             only proposals you approve individually",
            safe(preset_server),
            safe(&selected_server)
        );
    }

    let sensitive_patterns = merged_sensitive_patterns(preset.as_ref(), existing.as_ref());
    let sensitive = SensitiveMatcher::new(&sensitive_patterns, base)?;
    let selected: Vec<&ObservedEvent> = events
        .iter()
        .filter(|e| e.server == selected_server)
        .collect();
    let plan = build_plan(
        &selected,
        base,
        &sensitive,
        preset.as_ref(),
        existing.as_ref(),
    );

    writeln!(
        output,
        "Found {} tool calls across 1 server ({})",
        selected.len(),
        safe(&selected_server)
    )?;
    if servers.len() > 1 {
        writeln!(
            output,
            "({} event(s) for other servers ignored; review them separately with --server)",
            events.len() - selected.len()
        )?;
    }
    for ((tool, display, pattern), (calls, denied)) in &plan.sensitive {
        let pattern_note = if pattern.is_empty() {
            "sensitive_deny (flagged in log)".to_string()
        } else {
            format!("sensitive_deny:{pattern}")
        };
        writeln!(
            output,
            "  [deny]  {} -> {} ({}, {pattern_note} — always denied)",
            safe(tool),
            safe(display),
            call_count(*calls, *denied)
        )?;
    }
    for ((tool, reason), calls) in &plan.warnings {
        writeln!(
            output,
            "  [warn]  {}: {} ({calls} call(s)) — no allow rule proposed for unverifiable calls",
            safe(tool),
            safe(reason)
        )?;
    }
    for kept in &plan.already_present {
        writeln!(
            output,
            "  [keep]  {} (already in existing policy)",
            safe(kept)
        )?;
    }
    writeln!(
        output,
        "Answer y to approve a rule, anything else (or Enter) for No, q to cancel without writing."
    )?;

    let mut accepted: Vec<Proposal> = Vec::new();
    let mut rejected = 0usize;
    for proposal in &plan.proposals {
        match prompt_proposal(output, input, proposal)? {
            Answer::Yes => accepted.push(proposal.clone()),
            Answer::No => rejected += 1,
            Answer::Quit => {
                writeln!(output, "Review cancelled. No policy written.")?;
                return Ok(0);
            }
        }
    }

    // Decide whether anything gets written at all.
    if accepted.is_empty() && existing.is_none() {
        match prompt_yes_no(
            output,
            input,
            "No rules approved. Write a default-deny policy with sensitive_deny only?",
        )? {
            Answer::Yes => {}
            Answer::No | Answer::Quit => {
                writeln!(
                    output,
                    "No policy written. Accepted 0 proposal(s), rejected {rejected}."
                )?;
                return Ok(0);
            }
        }
    }
    if existing.is_some() {
        let question = format!(
            "Existing policy at {} will be backed up and replaced \
             (existing sensitive_deny patterns and deny rules are preserved). Replace it?",
            policy_path.display()
        );
        match prompt_yes_no(output, input, &question)? {
            Answer::Yes => {}
            Answer::No | Answer::Quit => {
                writeln!(
                    output,
                    "No policy written; existing policy left untouched. \
                     Accepted {} proposal(s), rejected {rejected}.",
                    accepted.len()
                )?;
                return Ok(0);
            }
        }
    }

    let text = generate_policy(
        &selected_server,
        &sensitive_patterns,
        existing.as_ref(),
        &accepted,
    );
    // The generated policy must pass the same parser+evaluator
    // enforce mode uses, before anything touches disk.
    Policy::parse(&text, base).context("generated policy failed validation; not writing it")?;
    let backup = write_policy_atomically(policy_path, &text, existing.is_some())?;

    writeln!(output, "Saved policy to {}", policy_path.display())?;
    if let Some(backup) = backup {
        writeln!(output, "Previous policy backed up to {}", backup.display())?;
    }
    writeln!(
        output,
        "Accepted {} proposal(s), rejected {rejected}.",
        accepted.len()
    )?;
    writeln!(
        output,
        "Next: mcp-lurk run --mode enforce --policy {} -- <your-mcp-server-cmd>",
        policy_path.display()
    )?;
    Ok(0)
}

fn load_existing_policy(policy_path: &Path, base: &Path) -> Result<Option<PolicyDocument>> {
    if !policy_path.exists() {
        return Ok(None);
    }
    if !policy_path.is_file() {
        anyhow::bail!(
            "policy path {} exists but is not a file; refusing to replace it",
            policy_path.display()
        );
    }
    let (_, document) = Policy::load_document(policy_path, base).with_context(|| {
        format!(
            "existing policy {} is invalid; refusing to overwrite it",
            policy_path.display()
        )
    })?;
    if document.default_allow {
        diag!(
            "mcp-lurk: note: existing policy sets default_action = \"allow\"; \
             the reviewed policy will use default_action = \"deny\""
        );
    }
    Ok(Some(document))
}

/// Read one line with a hard size cap, discarding the remainder
/// of an over-cap line. Returns `None` at EOF, else the line
/// bytes (newline included when present) and whether it exceeded
/// `cap`. A crafted log or answer stream must not make review
/// buffer an unbounded line.
fn read_bounded_line(
    reader: &mut (impl BufRead + ?Sized),
    cap: usize,
) -> std::io::Result<Option<(Vec<u8>, bool)>> {
    use std::io::Read as _;
    let mut line = Vec::new();
    let read = (&mut *reader)
        .take(cap as u64 + 1)
        .read_until(b'\n', &mut line)?;
    if read == 0 {
        return Ok(None);
    }
    let oversized = line.len() > cap;
    if oversized && !line.ends_with(b"\n") {
        // Discard through the next newline in bounded chunks.
        loop {
            let mut chunk = Vec::new();
            let read = (&mut *reader).take(8192).read_until(b'\n', &mut chunk)?;
            if read == 0 || chunk.ends_with(b"\n") {
                break;
            }
        }
    }
    Ok(Some((line, oversized)))
}

/// Read and validate events. Corrupt lines — invalid JSON, invalid
/// UTF-8, oversized — are counted and skipped, never panicked on
/// and never fatal (acceptance criterion 6).
fn read_events(log_path: &Path) -> Result<(Vec<ObservedEvent>, usize)> {
    // Same order as the proxy's inspect cap: a real event line is
    // derived from one inspected tools/call line.
    const MAX_EVENT_LINE: usize = 16 * 1024 * 1024;
    let file = std::fs::File::open(log_path).with_context(|| {
        format!(
            "event log {} not found; run with --mode watch first, \
             use your MCP server for a while, then run `mcp-lurk review` again",
            log_path.display()
        )
    })?;
    let mut reader = std::io::BufReader::new(file);
    let mut events = Vec::new();
    let mut corrupt = 0usize;
    loop {
        let Some((line, oversized)) = read_bounded_line(&mut reader, MAX_EVENT_LINE)
            .with_context(|| format!("failed to read event log {}", log_path.display()))?
        else {
            break;
        };
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        if oversized {
            corrupt += 1;
            continue;
        }
        match parse_event(&line) {
            Some(event) => events.push(event),
            None => corrupt += 1,
        }
    }
    Ok((events, corrupt))
}

fn parse_event(line: &[u8]) -> Option<ObservedEvent> {
    let value: Value = serde_json::from_slice(line).ok()?;
    let object = value.as_object()?;
    let string_field = |name: &str| object.get(name)?.as_str().map(str::to_string);
    let string_array = |name: &str| -> Option<Vec<String>> {
        object
            .get(name)?
            .as_array()?
            .iter()
            .map(|v| v.as_str().map(str::to_string))
            .collect()
    };
    let bool_field = |name: &str| object.get(name)?.as_bool();
    let server = string_field("server")?;
    let tool = string_field("tool")?;
    if server.trim().is_empty() || tool.trim().is_empty() {
        return None;
    }
    let _ts = string_field("ts")?;
    let paths = string_array("paths")?;
    let _arg_keys = string_array("arg_keys")?;
    let _path_args = string_array("path_args")?;
    let _redacted = bool_field("redacted")?;
    let sensitive = bool_field("sensitive")?;
    let _would_deny = bool_field("would_deny")?;
    let decision = string_field("decision")?;
    if decision != "allow" && decision != "deny" {
        return None;
    }
    let reason = string_field("reason")?;
    let would_deny_reason = match object.get("would_deny_reason")? {
        Value::Null => None,
        Value::String(text) => Some(text.clone()),
        _ => return None,
    };
    Some(ObservedEvent {
        server,
        tool,
        paths,
        sensitive,
        decision_deny: decision == "deny",
        would_deny_reason,
        reason,
    })
}

/// Built-in defaults, then preset patterns, then existing-policy
/// patterns, de-duplicated. Review never weakens `sensitive_deny`.
fn merged_sensitive_patterns(
    preset: Option<&PolicyDocument>,
    existing: Option<&PolicyDocument>,
) -> Vec<String> {
    let mut patterns: Vec<String> = Vec::new();
    let mut push = |pattern: &str| {
        if !patterns.iter().any(|p| p == pattern) {
            patterns.push(pattern.to_string());
        }
    };
    for pattern in DEFAULT_SENSITIVE_DENY {
        push(pattern);
    }
    for document in [preset, existing].into_iter().flatten() {
        if let Some(list) = &document.sensitive_deny {
            for pattern in list {
                push(pattern);
            }
        }
    }
    patterns
}

fn build_plan(
    events: &[&ObservedEvent],
    base: &Path,
    sensitive: &SensitiveMatcher,
    preset: Option<&PolicyDocument>,
    existing: Option<&PolicyDocument>,
) -> ReviewPlan {
    let mut plan = ReviewPlan::default();
    let mut proposals: BTreeMap<String, Proposal> = BTreeMap::new();
    let base_slashed = base.to_string_lossy().replace('\\', "/");
    let base_str = strip_windows_verbatim(&base_slashed)
        .trim_end_matches('/')
        .to_string();

    for event in events {
        let reason = event
            .would_deny_reason
            .clone()
            .or_else(|| event.decision_deny.then(|| event.reason.clone()));
        // Normalize recorded paths again: a hand-edited log must
        // not smuggle a traversal past the sensitive check.
        let mut normalized: Vec<String> = Vec::new();
        let mut seen_normalized: HashSet<String> = HashSet::new();
        let mut malformed_log_path = false;
        for path in &event.paths {
            match normalize_path(path, base) {
                Ok(path) => {
                    if seen_normalized.insert(path.clone()) {
                        normalized.push(path);
                    }
                }
                Err(()) => malformed_log_path = true,
            }
        }
        let sensitive_hits: Vec<(String, String)> = normalized
            .iter()
            .filter_map(|path| {
                sensitive
                    .matched_pattern(path)
                    .map(|pattern| (path.clone(), pattern.to_string()))
            })
            .collect();
        let reason_sensitive = reason
            .as_deref()
            .is_some_and(|r| r.starts_with("sensitive_deny"));
        if event.sensitive || !sensitive_hits.is_empty() || reason_sensitive {
            if sensitive_hits.is_empty() {
                let display = normalized
                    .first()
                    .map(|p| display_path(p, &base_str))
                    .unwrap_or_else(|| "(sensitive path)".to_string());
                let entry = plan
                    .sensitive
                    .entry((event.tool.clone(), display, String::new()))
                    .or_default();
                entry.0 += 1;
                entry.1 += usize::from(event.decision_deny);
            }
            for (path, pattern) in sensitive_hits {
                let entry = plan
                    .sensitive
                    .entry((event.tool.clone(), display_path(&path, &base_str), pattern))
                    .or_default();
                entry.0 += 1;
                entry.1 += usize::from(event.decision_deny);
            }
            continue;
        }
        if malformed_log_path {
            *plan
                .warnings
                .entry((event.tool.clone(), "malformed_path_in_log".to_string()))
                .or_default() += 1;
            continue;
        }
        if let Some(reason) = &reason
            && !proposal_eligible_reason(reason)
        {
            *plan
                .warnings
                .entry((event.tool.clone(), reason.clone()))
                .or_default() += 1;
            continue;
        }
        if normalized.is_empty() {
            merge_proposal(
                &mut proposals,
                Proposal {
                    tool: event.tool.clone(),
                    kind: ProposalKind::ToolOnly,
                    observed_calls: 1,
                    previously_denied: usize::from(event.decision_deny),
                    from_preset: false,
                    examples: Vec::new(),
                },
            );
            continue;
        }
        let mut counted: HashSet<String> = HashSet::new();
        for path in &normalized {
            if path.contains(['*', '?', '[', '{']) {
                // A literal glob metacharacter in an observed path
                // cannot be written as a safe exact pattern in the
                // MVP pattern language; proposing it could widen.
                *plan
                    .warnings
                    .entry((
                        event.tool.clone(),
                        "path_contains_glob_metacharacters".to_string(),
                    ))
                    .or_default() += 1;
                continue;
            }
            let proposal = path_proposal(&event.tool, path, &base_str, event.decision_deny);
            let key = proposal.merge_key();
            if counted.insert(key) {
                merge_proposal(&mut proposals, proposal);
            } else if let Some(existing_proposal) = proposals.get_mut(&proposal.merge_key()) {
                push_example(existing_proposal, &display_path(path, &base_str));
            }
        }
    }

    if let Some(preset) = preset {
        for rule in &preset.rules {
            match (&rule.paths, rule.allow) {
                (Some(patterns), true) => {
                    for pattern in patterns {
                        merge_proposal(
                            &mut proposals,
                            Proposal {
                                tool: rule.tool.clone(),
                                kind: preset_allow_kind(pattern),
                                observed_calls: 0,
                                previously_denied: 0,
                                from_preset: true,
                                examples: Vec::new(),
                            },
                        );
                    }
                }
                (None, true) => merge_proposal(
                    &mut proposals,
                    Proposal {
                        tool: rule.tool.clone(),
                        kind: ProposalKind::ToolOnly,
                        observed_calls: 0,
                        previously_denied: 0,
                        from_preset: true,
                        examples: Vec::new(),
                    },
                ),
                (Some(patterns), false) => {
                    for pattern in patterns {
                        merge_proposal(
                            &mut proposals,
                            Proposal {
                                tool: rule.tool.clone(),
                                kind: ProposalKind::Deny {
                                    pattern: Some(pattern.clone()),
                                    reason: rule.reason.clone(),
                                },
                                observed_calls: 0,
                                previously_denied: 0,
                                from_preset: true,
                                examples: Vec::new(),
                            },
                        );
                    }
                }
                (None, false) => merge_proposal(
                    &mut proposals,
                    Proposal {
                        tool: rule.tool.clone(),
                        kind: ProposalKind::Deny {
                            pattern: None,
                            reason: rule.reason.clone(),
                        },
                        observed_calls: 0,
                        previously_denied: 0,
                        from_preset: true,
                        examples: Vec::new(),
                    },
                ),
            }
        }
    }

    // Drop proposals the existing policy already grants exactly;
    // re-running review must not duplicate or widen rules.
    if let Some(existing) = existing {
        let tool_only_tools: HashSet<&str> = existing
            .rules
            .iter()
            .filter(|r| r.allow && r.paths.is_none())
            .map(|r| r.tool.as_str())
            .collect();
        proposals.retain(|_, proposal| {
            let already = match &proposal.kind {
                ProposalKind::AllowPath { pattern, .. } => {
                    tool_only_tools.contains(proposal.tool.as_str())
                        || existing.rules.iter().any(|r| {
                            r.allow
                                && r.tool == proposal.tool
                                && r.paths
                                    .as_ref()
                                    .is_some_and(|paths| paths.iter().any(|p| p == pattern))
                        })
                }
                ProposalKind::ToolOnly => tool_only_tools.contains(proposal.tool.as_str()),
                ProposalKind::Deny { pattern, .. } => existing.rules.iter().any(|r| {
                    !r.allow
                        && r.tool == proposal.tool
                        && match (&r.paths, pattern) {
                            (None, None) => true,
                            (Some(paths), Some(pattern)) => paths.iter().any(|p| p == pattern),
                            _ => false,
                        }
                }),
            };
            if already {
                plan.already_present.push(describe_proposal(proposal));
            }
            !already
        });
        plan.already_present.sort();
        plan.already_present.dedup();
    }

    plan.proposals = proposals.into_values().collect();
    plan.proposals.sort_by_key(|p| p.sort_key());
    plan
}

/// Reasons under which an observed call may become an allow
/// proposal. Anything else (malformed, unrecognized, explicit
/// deny, unknown) is a warning, never a proposal.
fn proposal_eligible_reason(reason: &str) -> bool {
    reason == "default_deny"
        || reason == "no_recognized_path"
        || reason == "default_allow"
        || reason == "no_sensitive_match"
        || reason.starts_with("path_not_allowed:")
        || reason.starts_with("allow_rule:")
        || reason.starts_with("tool_only_allow:")
}

fn merge_proposal(proposals: &mut BTreeMap<String, Proposal>, proposal: Proposal) {
    let key = proposal.merge_key();
    match proposals.get_mut(&key) {
        Some(existing) => {
            existing.observed_calls += proposal.observed_calls;
            existing.previously_denied += proposal.previously_denied;
            existing.from_preset |= proposal.from_preset;
            for example in proposal.examples {
                push_example(existing, &example);
            }
        }
        None => {
            proposals.insert(key, proposal);
        }
    }
}

fn push_example(proposal: &mut Proposal, example: &str) {
    if proposal.examples.len() < 2 && !proposal.examples.iter().any(|e| e == example) {
        proposal.examples.push(example.to_string());
    }
}

/// The anti-over-allow proposal for one observed path: the
/// observed directory itself when the path is a directory, its
/// parent directory for a file, and the exact file when it sits
/// directly in the base directory or filesystem root (never
/// `./**` or `/**`).
fn path_proposal(tool: &str, path: &str, base_str: &str, denied: bool) -> Proposal {
    let is_dir = Path::new(path).is_dir();
    let parent = parent_str(path);
    let (pattern, directory) = if path == base_str || path == "/" {
        (display_path(path, base_str), None)
    } else if is_dir {
        (
            format!("{}/**", display_path(path, base_str).trim_end_matches('/')),
            Some(display_path(path, base_str)),
        )
    } else if parent == base_str || parent == "/" || is_drive_root(&parent) {
        (display_path(path, base_str), None)
    } else {
        (
            format!("{}/**", display_path(&parent, base_str)),
            Some(display_path(&parent, base_str)),
        )
    };
    let absolute = pattern.starts_with('/') || pattern.contains(":/") || pattern.starts_with("//");
    Proposal {
        tool: tool.to_string(),
        kind: ProposalKind::AllowPath {
            pattern,
            directory,
            absolute,
        },
        observed_calls: 1,
        previously_denied: usize::from(denied),
        from_preset: false,
        examples: vec![display_path(path, base_str)],
    }
}

fn preset_allow_kind(pattern: &str) -> ProposalKind {
    let directory = pattern.strip_suffix("/**").map(|dir| dir.to_string());
    let absolute = pattern.starts_with('/') || pattern.contains(":/") || pattern.starts_with("//");
    ProposalKind::AllowPath {
        pattern: pattern.to_string(),
        directory,
        absolute,
    }
}

fn parent_str(path: &str) -> String {
    match path.rsplit_once('/') {
        Some(("", _)) => "/".to_string(),
        Some((parent, _)) => parent.to_string(),
        None => String::new(),
    }
}

fn is_drive_root(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
}

/// Display a normalized absolute path relative to the base
/// directory (`./src/main.rs`) when under it, absolute otherwise.
fn display_path(path: &str, base_str: &str) -> String {
    if path == base_str {
        return "./".to_string();
    }
    if let Some(rest) = path.strip_prefix(&format!("{base_str}/")) {
        return format!("./{rest}");
    }
    path.to_string()
}

/// Neutralize control and bidi/format characters in
/// log/preset-derived strings before printing them, so a crafted
/// tool name or path cannot spoof extra prompt lines or visually
/// reorder one on the terminal.
fn safe(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_control()
                || matches!(
                    c,
                    '\u{061c}'
                        | '\u{200b}'..='\u{200f}'
                        | '\u{202a}'..='\u{202e}'
                        | '\u{2060}'..='\u{2064}'
                        | '\u{2066}'..='\u{2069}'
                        | '\u{feff}'
                )
            {
                '?'
            } else {
                c
            }
        })
        .collect()
}

fn call_count(calls: usize, denied: usize) -> String {
    let noun = if calls == 1 { "call" } else { "calls" };
    if denied > 0 {
        format!("{calls} {noun}, {denied} previously denied")
    } else {
        format!("{calls} {noun}")
    }
}

fn describe_proposal(proposal: &Proposal) -> String {
    match &proposal.kind {
        ProposalKind::AllowPath { pattern, .. } => {
            format!("{} -> {pattern}", proposal.tool)
        }
        ProposalKind::ToolOnly => format!("{} -> (tool-only, any arguments)", proposal.tool),
        ProposalKind::Deny { pattern, .. } => match pattern {
            Some(pattern) => format!("{} -> deny {pattern}", proposal.tool),
            None => format!("{} -> deny (all calls)", proposal.tool),
        },
    }
}

fn prompt_proposal(
    output: &mut dyn Write,
    input: &mut dyn BufRead,
    proposal: &Proposal,
) -> Result<Answer> {
    let source = match (proposal.observed_calls, proposal.from_preset) {
        (0, true) => "preset, not observed".to_string(),
        (calls, true) => format!(
            "{}, also in preset",
            call_count(calls, proposal.previously_denied)
        ),
        (calls, false) => call_count(calls, proposal.previously_denied),
    };
    let examples = if proposal.examples.is_empty() {
        String::new()
    } else {
        format!(
            ", e.g. {}",
            proposal
                .examples
                .iter()
                .map(String::as_str)
                .map(safe)
                .collect::<Vec<_>>()
                .join(", ")
        )
    };
    match &proposal.kind {
        ProposalKind::AllowPath {
            pattern,
            directory,
            absolute,
        } => {
            writeln!(
                output,
                "  [allow] {} -> {} ({source}{examples})",
                safe(&proposal.tool),
                safe(pattern)
            )?;
            let breadth = match directory {
                Some(dir) => {
                    format!(
                        "Allows everything under {}, including files not observed.",
                        safe(dir)
                    )
                }
                None => "Allows exactly this path.".to_string(),
            };
            let absolute_note = if *absolute {
                " This is an absolute path outside the base directory."
            } else {
                ""
            };
            write!(output, "          {breadth}{absolute_note} Allow? [y/N]: ")?;
        }
        ProposalKind::ToolOnly => {
            writeln!(
                output,
                "  [allow] {} -> (tool-only, any arguments) ({source})",
                safe(&proposal.tool)
            )?;
            write!(
                output,
                "          WARNING: allows {} with any arguments, with no path \
                 check beyond sensitive_deny. Allow? [y/N]: ",
                safe(&proposal.tool)
            )?;
        }
        ProposalKind::Deny { pattern, reason } => {
            let target = pattern.as_deref().unwrap_or("(all calls)");
            writeln!(
                output,
                "  [deny]  {} -> {} ({source})",
                safe(&proposal.tool),
                safe(target)
            )?;
            let reason_note = reason
                .as_ref()
                .map(|r| format!(" Reason: {}.", safe(r)))
                .unwrap_or_default();
            write!(
                output,
                "          Preset proposal: denies {} {}.{reason_note} Add this deny rule? [y/N]: ",
                safe(&proposal.tool),
                if pattern.is_some() {
                    "for matching paths"
                } else {
                    "outright"
                }
            )?;
        }
    }
    output.flush()?;
    read_answer(input)
}

fn prompt_yes_no(
    output: &mut dyn Write,
    input: &mut dyn BufRead,
    question: &str,
) -> Result<Answer> {
    write!(output, "{} [y/N]: ", safe(question))?;
    output.flush()?;
    read_answer(input)
}

fn read_answer(input: &mut dyn BufRead) -> Result<Answer> {
    // Bounded, byte-based: invalid UTF-8 or an overlong line is
    // simply not an explicit `y`, so it means No — never an error
    // that aborts review halfway through the prompts.
    match read_bounded_line(input, 4096).context("failed to read answer")? {
        None => Ok(parse_answer(None)),
        Some((line, oversized)) => {
            if oversized {
                return Ok(Answer::No);
            }
            Ok(parse_answer(Some(&String::from_utf8_lossy(&line))))
        }
    }
}

/// Render the reviewed policy. Existing rules are preserved,
/// accepted path patterns merge per tool, and `default_action`
/// is always `deny` (review never generates `allow`).
fn generate_policy(
    server: &str,
    sensitive_patterns: &[String],
    existing: Option<&PolicyDocument>,
    accepted: &[Proposal],
) -> String {
    let mut rules: Vec<RuleDocument> = existing.map(|e| e.rules.clone()).unwrap_or_default();

    let mut accepted_paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut accepted_tool_only: Vec<String> = Vec::new();
    let mut accepted_deny: Vec<(String, Option<String>, Option<String>)> = Vec::new();
    for proposal in accepted {
        match &proposal.kind {
            ProposalKind::AllowPath { pattern, .. } => {
                let patterns = accepted_paths.entry(proposal.tool.clone()).or_default();
                if !patterns.contains(pattern) {
                    patterns.push(pattern.clone());
                }
            }
            ProposalKind::ToolOnly => {
                if !accepted_tool_only.contains(&proposal.tool) {
                    accepted_tool_only.push(proposal.tool.clone());
                }
            }
            ProposalKind::Deny { pattern, reason } => {
                accepted_deny.push((proposal.tool.clone(), pattern.clone(), reason.clone()));
            }
        }
    }
    for (tool, mut patterns) in accepted_paths {
        patterns.sort();
        if let Some(existing_patterns) = rules
            .iter_mut()
            .find(|r| r.allow && r.tool == tool && r.paths.is_some())
            .and_then(|rule| rule.paths.as_mut())
        {
            for pattern in patterns {
                if !existing_patterns.contains(&pattern) {
                    existing_patterns.push(pattern);
                }
            }
            existing_patterns.sort();
        } else if !rules
            .iter()
            .any(|r| r.allow && r.tool == tool && r.paths.is_none())
        {
            rules.push(RuleDocument {
                tool,
                allow: true,
                paths: Some(patterns),
                reason: None,
            });
        }
    }
    for tool in accepted_tool_only {
        if !rules
            .iter()
            .any(|r| r.allow && r.tool == tool && r.paths.is_none())
        {
            rules.push(RuleDocument {
                tool,
                allow: true,
                paths: None,
                reason: None,
            });
        }
    }
    for (tool, pattern, reason) in accepted_deny {
        match pattern {
            None => {
                if !rules
                    .iter()
                    .any(|r| !r.allow && r.tool == tool && r.paths.is_none())
                {
                    rules.push(RuleDocument {
                        tool,
                        allow: false,
                        paths: None,
                        reason,
                    });
                }
            }
            Some(pattern) => {
                if let Some(paths) = rules
                    .iter_mut()
                    .find(|r| !r.allow && r.tool == tool && r.paths.is_some())
                    .and_then(|rule| rule.paths.as_mut())
                {
                    if !paths.contains(&pattern) {
                        paths.push(pattern);
                        paths.sort();
                    }
                } else {
                    rules.push(RuleDocument {
                        tool,
                        allow: false,
                        paths: Some(vec![pattern]),
                        reason,
                    });
                }
            }
        }
    }

    let mut text = String::new();
    text.push_str("# Generated by `mcp-lurk review` from observed tools/call events.\n");
    text.push_str("# Review never widens access beyond an observed directory;\n");
    text.push_str("# edit by hand only if you mean to grant more.\n");
    text.push_str("version = 1\n");
    text.push_str(&format!("server = {}\n", toml_string(server)));
    text.push_str("default_action = \"deny\"\n");
    text.push_str("sensitive_deny = [\n");
    for pattern in sensitive_patterns {
        text.push_str(&format!("  {},\n", toml_string(pattern)));
    }
    text.push_str("]\n");
    for rule in &rules {
        text.push_str("\n[[rules]]\n");
        text.push_str(&format!("tool = {}\n", toml_string(&rule.tool)));
        text.push_str(if rule.allow {
            "action = \"allow\"\n"
        } else {
            "action = \"deny\"\n"
        });
        if let Some(paths) = &rule.paths {
            let key = if rule.allow {
                "allow_paths"
            } else {
                "deny_paths"
            };
            let rendered: Vec<String> = paths.iter().map(|p| toml_string(p)).collect();
            text.push_str(&format!("{key} = [{}]\n", rendered.join(", ")));
        }
        if let Some(reason) = &rule.reason {
            text.push_str(&format!("reason = {}\n", toml_string(reason)));
        }
    }
    text
}

fn toml_string(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".to_string())
}

/// Write via a temp file in the same directory + rename, `0600`
/// on Unix. An existing policy is first copied to a unique
/// `.bak` name so a confirmed replace never destroys it.
fn write_policy_atomically(
    policy_path: &Path,
    text: &str,
    backup_existing: bool,
) -> Result<Option<PathBuf>> {
    let parent = match policy_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    std::fs::create_dir_all(&parent)
        .with_context(|| format!("failed to create policy directory {}", parent.display()))?;
    let file_name = policy_path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "policy.toml".to_string());
    let temp_path = parent.join(format!(".{file_name}.tmp-{}", std::process::id()));
    let write_temp = |path: &Path, bytes: &[u8]| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(path)
            .with_context(|| format!("failed to create {}", path.display()))?;
        file.write_all(bytes)
            .and_then(|()| file.sync_all())
            .with_context(|| format!("failed to write {}", path.display()))
    };
    if temp_path.exists() {
        let _ = std::fs::remove_file(&temp_path);
    }
    if let Err(error) = write_temp(&temp_path, text.as_bytes()) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(error);
    }

    let mut backup = None;
    if backup_existing && policy_path.exists() {
        let mut candidate = parent.join(format!("{file_name}.bak"));
        let mut suffix = 1;
        while candidate.exists() {
            candidate = parent.join(format!("{file_name}.bak.{suffix}"));
            suffix += 1;
        }
        let bytes = match std::fs::read(policy_path) {
            Ok(bytes) => bytes,
            Err(error) => {
                let _ = std::fs::remove_file(&temp_path);
                return Err(error).with_context(|| {
                    format!("failed to read existing policy {}", policy_path.display())
                });
            }
        };
        if let Err(error) = write_temp(&candidate, &bytes) {
            let _ = std::fs::remove_file(&temp_path);
            let _ = std::fs::remove_file(&candidate);
            return Err(error);
        }
        backup = Some(candidate);
    }
    if let Err(error) = std::fs::rename(&temp_path, policy_path) {
        let _ = std::fs::remove_file(&temp_path);
        return Err(error)
            .with_context(|| format!("failed to write policy file {}", policy_path.display()));
    }
    Ok(backup)
}

fn same_path(a: &Path, b: &Path) -> bool {
    fn absolutize(path: &Path) -> PathBuf {
        if let Ok(canonical) = std::fs::canonicalize(path) {
            return canonical;
        }
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(path)
        };
        // Lexical cleanup for `.`/`..` in the non-existent tail.
        let mut cleaned = PathBuf::new();
        for component in absolute.components() {
            match component {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    cleaned.pop();
                }
                other => cleaned.push(other.as_os_str()),
            }
        }
        cleaned
    }
    absolutize(a) == absolutize(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_explicit_yes_agrees() {
        assert_eq!(parse_answer(Some("y\n")), Answer::Yes);
        assert_eq!(parse_answer(Some("YES")), Answer::Yes);
        assert_eq!(parse_answer(Some("q")), Answer::Quit);
        assert_eq!(parse_answer(Some("\n")), Answer::No);
        assert_eq!(parse_answer(Some("maybe")), Answer::No);
        assert_eq!(parse_answer(Some("yes to all")), Answer::No);
        assert_eq!(parse_answer(None), Answer::No);
    }

    fn observed(
        tool: &str,
        paths: &[&str],
        sensitive: bool,
        reason: Option<&str>,
    ) -> ObservedEvent {
        ObservedEvent {
            server: "filesystem".to_string(),
            tool: tool.to_string(),
            paths: paths.iter().map(|p| p.to_string()).collect(),
            sensitive,
            decision_deny: false,
            would_deny_reason: reason.map(str::to_string),
            reason: "watch_mode".to_string(),
        }
    }

    #[test]
    fn grouping_never_merges_to_common_prefix() {
        let sensitive = SensitiveMatcher::with_defaults().expect("defaults");
        let events = [
            observed("read_file", &["/project/src/auth/login.rs"], false, None),
            observed("read_file", &["/project/src/public/page.rs"], false, None),
            observed("read_file", &["/project/Cargo.toml"], false, None),
            observed(
                "read_file",
                &["/project/.env"],
                true,
                Some("sensitive_deny:**/.env"),
            ),
        ];
        let refs: Vec<&ObservedEvent> = events.iter().collect();
        let plan = build_plan(&refs, Path::new("/project"), &sensitive, None, None);
        let patterns: Vec<String> = plan.proposals.iter().map(describe_proposal).collect();
        assert_eq!(
            patterns,
            vec![
                "read_file -> ./Cargo.toml".to_string(),
                "read_file -> ./src/auth/**".to_string(),
                "read_file -> ./src/public/**".to_string(),
            ]
        );
        assert_eq!(plan.sensitive.len(), 1);
    }

    #[test]
    fn safe_neutralizes_control_and_bidi_spoofing() {
        assert_eq!(safe("a\u{1b}[2Jb\nc\rd"), "a?[2Jb?c?d");
        // Bidi overrides / zero-width format chars can visually
        // reorder a prompt line without any control character.
        assert_eq!(safe("x\u{202e}y\u{2066}z\u{200b}"), "x?y?z?");
    }

    #[test]
    fn invalid_utf8_answer_means_no_not_an_error() {
        let mut input = std::io::Cursor::new(vec![0xff, 0xfe, b'\n']);
        assert_eq!(read_answer(&mut input).expect("answer"), Answer::No);
    }

    #[test]
    fn bounded_line_discards_oversized_remainder() {
        let mut input = std::io::Cursor::new(b"0123456789abcdef\nnext\n".to_vec());
        let (line, oversized) = read_bounded_line(&mut input, 8)
            .expect("read")
            .expect("line");
        assert!(oversized);
        assert_eq!(line.len(), 9);
        let (line, oversized) = read_bounded_line(&mut input, 8)
            .expect("read")
            .expect("line");
        assert!(!oversized);
        assert_eq!(line, b"next\n");
    }

    #[test]
    fn generated_policy_validates_and_defaults_deny() {
        let accepted = vec![Proposal {
            tool: "read_file".to_string(),
            kind: ProposalKind::AllowPath {
                pattern: "./src/**".to_string(),
                directory: Some("./src".to_string()),
                absolute: false,
            },
            observed_calls: 1,
            previously_denied: 0,
            from_preset: false,
            examples: Vec::new(),
        }];
        let patterns = merged_sensitive_patterns(None, None);
        let text = generate_policy("filesystem", &patterns, None, &accepted);
        assert!(text.contains("default_action = \"deny\""));
        Policy::parse(&text, Path::new("/project")).expect("generated policy parses");
    }
}
