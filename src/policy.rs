//! Policy parsing/evaluation, path extraction, and normalization.
//!
//! Stage 4 (SPEC.md sections 4.2-4.5): the full `policy.toml`
//! parser and evaluator — `sensitive_deny` hard blocks first, then
//! explicit deny rules, then allow rules (path rules and tool-only
//! rules), then `default_action` — with fail-closed semantics for
//! anything unverifiable. Path extraction from recognized argument
//! names, normalization (relative resolution against the base
//! directory, `.`/`..` collapse, symlink resolution, `\` to `/`),
//! and glob matching via `globset` are shared with watch mode's
//! `would_deny` evaluation, so both modes judge a call identically.

use std::borrow::Cow;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use globset::{Glob, GlobBuilder, GlobSet, GlobSetBuilder};
use serde::Deserialize;
use serde_json::Value;

/// Built-in `sensitive_deny` patterns used when no policy file
/// supplies its own list (SPEC.md section 4.4). Mirrors the shipped
/// `presets/filesystem-basic.toml` list.
pub const DEFAULT_SENSITIVE_DENY: &[&str] = &[
    "**/.env",
    "**/.env.*",
    "**/.git/config",
    "**/.ssh/**",
    "**/id_rsa*",
    "**/id_ed25519*",
    "**/*.pem",
    "**/*.key",
    "**/.aws/credentials",
    "**/.npmrc",
];

/// Recognized path argument names (SPEC.md section 4.3, exact and
/// case-sensitive; snake_case and camelCase spellings listed).
const RECOGNIZED_PATH_ARGS: &[&str] = &[
    "path",
    "paths",
    "file_path",
    "filePath",
    "filepath",
    "file",
    "files",
    "filename",
    "file_name",
    "fileName",
    "directory",
    "directory_path",
    "directoryPath",
    "dir",
    "dir_path",
    "folder",
    "folder_path",
    "root",
    "root_path",
    "rootPath",
    "source_path",
    "sourcePath",
    "destination_path",
    "destinationPath",
    "src",
    "dest",
    "source",
    "destination",
    "from_path",
    "to_path",
    "old_path",
    "new_path",
    "target_path",
    "targetPath",
    "uri",
    "file_uri",
    "fileUri",
];

/// Argument names whose values are paths only as `file://` URIs.
const URI_ARGS: &[&str] = &["uri", "file_uri", "fileUri"];

/// Free-text keys exempt from the unrecognized path-like scan
/// (SPEC.md section 4.3): their values legitimately contain path-like
/// text. Still subject to secret redaction.
const FREE_TEXT_KEYS: &[&str] = &[
    "content",
    "text",
    "query",
    "search_query",
    "prompt",
    "message",
    "code",
    "old_text",
    "new_text",
    "replacement",
    "data",
    "description",
    "title",
];

/// Payload keys whose presence means a value was withheld from the
/// event log, so `redacted` is true.
const PAYLOAD_KEYS: &[&str] = &[
    "content",
    "data",
    "code",
    "old_text",
    "new_text",
    "replacement",
];

/// Key-name fragments that mark a value as secret-like.
const SECRET_KEY_FRAGMENTS: &[&str] = &[
    "api_key",
    "apikey",
    "api-key",
    "token",
    "secret",
    "password",
    "passwd",
    "authorization",
    "credential",
    "private_key",
    "access_key",
];

/// String values longer than this are "large payloads" for redaction.
const LARGE_VALUE_LEN: usize = 1024;

/// Paths longer than this are malformed. 32 KiB is the Windows
/// long-path ceiling and far beyond any real filesystem path;
/// without a cap, a pathological argument (tens of thousands of
/// components inside one 16 MiB line) makes normalization walk
/// every ancestor with a `canonicalize` syscall.
const MAX_PATH_LEN: usize = 32 * 1024;

/// Compiled glob patterns with literal-separator semantics
/// (SPEC.md section 4.5). A trailing `/**` also matches the
/// directory itself, so `**/.ssh/**` and `./src/**` cover the
/// directory and everything under it.
#[derive(Clone)]
pub struct GlobMatcher {
    /// Display form per compiled glob (the pattern as written in
    /// the policy), parallel to the glob set's indices.
    display: Vec<String>,
    set: GlobSet,
}

impl GlobMatcher {
    /// Compile `(display, glob)` entries. The glob form is what
    /// matching runs against (already normalized); the display form
    /// is what reasons report.
    fn new(entries: &[(String, String)], case_insensitive: bool) -> Result<Self> {
        let mut builder = GlobSetBuilder::new();
        let mut display: Vec<String> = Vec::new();
        for (shown, glob) in entries {
            add_glob(&mut builder, glob, case_insensitive)
                .with_context(|| format!("invalid glob pattern `{shown}`"))?;
            display.push(shown.clone());
            if let Some(dir) = glob.strip_suffix("/**")
                && !dir.is_empty()
            {
                add_glob(&mut builder, dir, case_insensitive)
                    .with_context(|| format!("invalid glob pattern `{shown}`"))?;
                display.push(shown.clone());
            }
        }
        let set = builder.build().context("failed to compile glob patterns")?;
        Ok(Self { display, set })
    }

    /// The display pattern first matching a normalized absolute
    /// path, if any.
    pub fn matched_pattern(&self, normalized_path: &str) -> Option<&str> {
        self.set
            .matches(normalized_path)
            .first()
            .map(|&index| self.display[index].as_str())
    }

    pub fn is_match(&self, normalized_path: &str) -> bool {
        self.matched_pattern(normalized_path).is_some()
    }
}

fn add_glob(builder: &mut GlobSetBuilder, pattern: &str, case_insensitive: bool) -> Result<()> {
    let glob: Glob = GlobBuilder::new(pattern)
        .literal_separator(true)
        .case_insensitive(case_insensitive)
        .build()
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    builder.add(glob);
    Ok(())
}

/// Compiled `sensitive_deny` patterns, matched case-insensitively
/// on every platform (SPEC.md section 4.5).
#[derive(Clone)]
pub struct SensitiveMatcher {
    inner: GlobMatcher,
}

impl SensitiveMatcher {
    pub fn new(patterns: &[String], base: &Path) -> Result<Self> {
        let mut entries: Vec<(String, String)> = Vec::new();
        for pattern in patterns {
            let shown = pattern.replace('\\', "/");
            let glob = sensitive_glob_form(&shown, base)
                .with_context(|| format!("invalid sensitive_deny pattern `{pattern}`"))?;
            entries.push((shown, glob));
        }
        Ok(Self {
            inner: GlobMatcher::new(&entries, true).context("invalid sensitive_deny pattern")?,
        })
    }

    pub fn with_defaults() -> Result<Self> {
        let patterns: Vec<String> = DEFAULT_SENSITIVE_DENY
            .iter()
            .map(|s| s.to_string())
            .collect();
        Self::new(&patterns, Path::new("/"))
    }

    /// The first pattern matching a normalized absolute path, if
    /// any. Also tries the path with Windows trailing dots/spaces
    /// and an alternate-data-stream suffix stripped from the final
    /// component (`.env.`, `.env:stream`), which a Windows
    /// filesystem would resolve to the sensitive file itself.
    pub fn matched_pattern(&self, normalized_path: &str) -> Option<&str> {
        if let Some(pattern) = self.inner.matched_pattern(normalized_path) {
            return Some(pattern);
        }
        let (dir, name) = match normalized_path.rsplit_once('/') {
            Some((dir, name)) => (dir, name),
            None => ("", normalized_path),
        };
        let trimmed = name
            .split(':')
            .next()
            .unwrap_or(name)
            .trim_end_matches(['.', ' ']);
        if trimmed != name && !trimmed.is_empty() {
            let variant = format!("{dir}/{trimmed}");
            return self.inner.matched_pattern(&variant);
        }
        None
    }

    pub fn is_sensitive(&self, normalized_path: &str) -> bool {
        self.matched_pattern(normalized_path).is_some()
    }
}

/// Glob form of a `sensitive_deny` pattern: `**/`-prefixed patterns
/// are suffix patterns matched at any depth, a pattern with no `/`
/// matches the file name at any depth, and any other pattern is
/// resolved like a rule pattern (relative to the base directory,
/// absolute as written) — a relative pattern must never silently
/// match nothing (SPEC.md 4.5).
fn sensitive_glob_form(pattern: &str, base: &Path) -> Result<String> {
    if pattern.starts_with("**/") {
        Ok(pattern.to_string())
    } else if !pattern.contains('/') {
        Ok(format!("**/{pattern}"))
    } else {
        normalize_rule_pattern(pattern, base)
    }
}

/// Strip a Windows verbatim (`\\?\C:\...`, `\\?\UNC\...`) or
/// device (`\\.\C:\...`) prefix from a `/`-separated path, leaving
/// the plain drive/UNC form patterns and extracted paths are
/// matched in. `canonicalize` returns verbatim paths on Windows,
/// so without this the matched form would carry a `//?/` prefix
/// no policy pattern writes. Other device paths (`\\.\pipe\...`,
/// volume GUIDs) are left untouched.
pub(crate) fn strip_windows_verbatim(slashed: &str) -> Cow<'_, str> {
    for prefix in ["//?/", "//./"] {
        if let Some(rest) = slashed.strip_prefix(prefix) {
            if rest
                .get(..4)
                .is_some_and(|head| head.eq_ignore_ascii_case("UNC/"))
            {
                return Cow::Owned(format!("//{}", &rest[4..]));
            }
            if is_drive_absolute(rest) {
                return Cow::Borrowed(rest);
            }
        }
    }
    Cow::Borrowed(slashed)
}

/// `C:/...` shape (drive letter, colon, separator).
fn is_drive_absolute(slashed: &str) -> bool {
    let bytes = slashed.as_bytes();
    bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/'
}

/// Collapse `.`/`..` in an absolute-form path (drive, UNC, or
/// rooted), preserving its prefix form.
fn collapse_absolute_form(slashed: &str) -> String {
    if is_drive_absolute(slashed) {
        format!("{}:{}", &slashed[..1], collapse_components(&slashed[2..]))
    } else if let Some(rest) = slashed.strip_prefix("//") {
        format!("//{}", collapse_components(rest).trim_start_matches('/'))
    } else {
        collapse_components(slashed)
    }
}

/// Base directory as a `/`-separated, verbatim-stripped string.
fn base_slash_string(base: &Path) -> String {
    let slashed = base.to_string_lossy().replace('\\', "/");
    strip_windows_verbatim(&slashed).into_owned()
}

/// Normalize a rule allow/deny pattern to absolute glob form:
/// relative patterns resolve against the base directory, `.`/`..`
/// collapse, and the literal prefix is symlink-resolved so a
/// pattern naming a symlinked directory matches the canonicalized
/// paths extraction produces. Drive-relative patterns are errors.
///
/// Literal text mcp-lurk itself injects into the glob (the base
/// directory, a symlink-resolved prefix) is glob-escaped: a `*` in
/// a real directory name must match only itself, never widen the
/// rule over sibling directories.
fn normalize_rule_pattern(raw: &str, base: &Path) -> Result<String> {
    if raw.is_empty() {
        anyhow::bail!("empty path pattern");
    }
    if raw.len() > MAX_PATH_LEN {
        anyhow::bail!("path pattern over {MAX_PATH_LEN} bytes");
    }
    let slashed = raw.replace('\\', "/");
    let slashed = strip_windows_verbatim(&slashed).into_owned();
    // `/C:/...` is the file-URI spelling of a drive path.
    let slashed = match slashed.strip_prefix('/') {
        Some(rest) if is_drive_absolute(rest) => rest.to_string(),
        _ => slashed,
    };
    let bytes = slashed.as_bytes();
    let absolute = if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() == 2 || bytes[2] != b'/' {
            anyhow::bail!("drive-relative path pattern `{raw}` is ambiguous");
        }
        collapse_absolute_form(&slashed)
    } else if slashed.starts_with('/') {
        collapse_absolute_form(&slashed)
    } else {
        let base_str = base_slash_string(base);
        let joined = format!(
            "{}/{slashed}",
            globset::escape(base_str.trim_end_matches('/'))
        );
        collapse_absolute_form(&joined)
    };
    // Symlink-resolve the literal prefix (up to the first glob
    // metacharacter component); the glob suffix stays lexical.
    // The resolved prefix is literal text, so escape it too: a
    // symlink target directory named `a*b` must not become a
    // wildcard. (An escaped base component contains `[`, so it
    // lands in the glob suffix and matches literally there.)
    let components: Vec<&str> = absolute.split('/').collect();
    let meta_at = components
        .iter()
        .position(|c| c.contains(['*', '?', '[', '{']));
    match meta_at {
        None => Ok(globset::escape(&resolve_symlinks(&absolute))),
        Some(0) => Ok(absolute),
        Some(index) => {
            let literal = components[..index].join("/");
            let literal = if literal.is_empty() {
                "/".to_string()
            } else {
                literal
            };
            let resolved = resolve_symlinks(&literal);
            Ok(format!(
                "{}/{}",
                globset::escape(resolved.trim_end_matches('/')),
                components[index..].join("/")
            ))
        }
    }
}

/// One `[[rules]]` entry, compiled.
pub struct Rule {
    pub tool: String,
    pub allow: bool,
    /// `None` for a tool-only allow / outright deny rule.
    pub paths: Option<GlobMatcher>,
    pub reason: Option<String>,
}

/// A parsed, compiled `policy.toml` (SPEC.md section 4.2).
pub struct Policy {
    pub server: Option<String>,
    pub default_allow: bool,
    sensitive: SensitiveMatcher,
    rules: Vec<Rule>,
}

/// The evaluation of one `tools/call`: the Decision enforce mode
/// applies and watch mode reports as `would_deny`.
#[derive(Debug, Clone)]
pub struct Evaluation {
    pub allowed: bool,
    pub reason: String,
    pub matched_rule: Option<String>,
    pub sensitive: bool,
}

impl Evaluation {
    fn deny(reason: String, matched_rule: Option<String>, sensitive: bool) -> Self {
        Self {
            allowed: false,
            reason,
            matched_rule,
            sensitive,
        }
    }

    fn allow(reason: String, matched_rule: Option<String>, sensitive: bool) -> Self {
        Self {
            allowed: true,
            reason,
            matched_rule,
            sensitive,
        }
    }
}

/// One `[[rules]]` entry as written in a policy/preset file,
/// before glob compilation. `review` uses this to preserve
/// existing rules and turn preset rules into proposals without
/// re-implementing policy parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleDocument {
    pub tool: String,
    pub allow: bool,
    /// `allow_paths` for allow rules, `deny_paths` for deny rules;
    /// `None` means tool-only allow / outright deny.
    pub paths: Option<Vec<String>>,
    pub reason: Option<String>,
}

/// A policy/preset file as written, validated by the same parser
/// enforce mode uses.
#[derive(Debug, Clone)]
pub struct PolicyDocument {
    pub server: Option<String>,
    pub default_allow: bool,
    /// `None` when the key is absent (built-in defaults apply);
    /// `Some(vec![])` is an explicit empty list.
    pub sensitive_deny: Option<Vec<String>>,
    pub rules: Vec<RuleDocument>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    version: Option<u32>,
    server: Option<String>,
    default_action: Option<String>,
    sensitive_deny: Option<Vec<String>>,
    #[serde(default)]
    rules: Vec<RuleFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    tool: String,
    action: String,
    allow_paths: Option<Vec<String>>,
    deny_paths: Option<Vec<String>>,
    reason: Option<String>,
}

impl Policy {
    /// Load and compile a policy file. Missing, unreadable, or
    /// invalid is an error: enforce/watch with an explicit policy
    /// must never silently fall back to something weaker.
    pub fn load(path: &Path, base: &Path) -> Result<Self> {
        Ok(Self::load_document(path, base)?.0)
    }

    /// Load a policy/preset file and also return it as written
    /// (for `review` preservation and preset proposals). Same
    /// validation as [`Policy::load`]; nothing is weakened.
    pub fn load_document(path: &Path, base: &Path) -> Result<(Self, PolicyDocument)> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read policy file {}", path.display()))?;
        Self::parse_document(&text, base)
            .with_context(|| format!("invalid policy file {}", path.display()))
    }

    /// Parse and compile policy TOML. Unknown fields are rejected
    /// (a typo like `defualt_action` must not silently change the
    /// security posture); `allow_paths = []` is an error, not a
    /// tool-only rule (SPEC.md section 4.2).
    pub fn parse(text: &str, base: &Path) -> Result<Self> {
        Ok(Self::parse_document(text, base)?.0)
    }

    /// Parse policy TOML, returning the compiled policy and the
    /// document as written.
    pub fn parse_document(text: &str, base: &Path) -> Result<(Self, PolicyDocument)> {
        let file: PolicyFile = toml::from_str(text).context("failed to parse policy TOML")?;
        match file.version {
            Some(1) => {}
            Some(other) => anyhow::bail!("unsupported policy version {other} (expected 1)"),
            None => anyhow::bail!("policy is missing `version = 1`"),
        }
        if let Some(server) = &file.server
            && server.trim().is_empty()
        {
            anyhow::bail!("policy `server` must not be empty");
        }
        let default_allow = match file.default_action.as_deref() {
            None | Some("deny") => false,
            Some("allow") => true,
            Some(other) => {
                anyhow::bail!("unknown default_action `{other}` (expected allow or deny)")
            }
        };
        let sensitive = match &file.sensitive_deny {
            Some(patterns) => SensitiveMatcher::new(patterns, base)?,
            None => SensitiveMatcher::with_defaults()?,
        };
        let mut rules = Vec::new();
        for rule in &file.rules {
            rules.push(compile_rule(rule, base)?);
        }
        let document = PolicyDocument {
            server: file.server.clone(),
            default_allow,
            sensitive_deny: file.sensitive_deny.clone(),
            rules: file
                .rules
                .iter()
                .map(|rule| RuleDocument {
                    tool: rule.tool.clone(),
                    allow: rule.action == "allow",
                    paths: if rule.action == "allow" {
                        rule.allow_paths.clone()
                    } else {
                        rule.deny_paths.clone()
                    },
                    reason: rule.reason.clone(),
                })
                .collect(),
        };
        Ok((
            Self {
                server: file.server,
                default_allow,
                sensitive,
                rules,
            },
            document,
        ))
    }

    pub fn sensitive(&self) -> &SensitiveMatcher {
        &self.sensitive
    }

    /// Evaluate one `tools/call` in SPEC.md order: `sensitive_deny`
    /// hard deny first, then malformed/unrecognized fail-closed
    /// checks, explicit deny rules, allow rules, `default_action`.
    /// `malformed_call` is a protocol-level defect (missing tool
    /// name, non-object arguments) and denies even under
    /// `default_action = "allow"`; the section 4.3 fail-closed
    /// checks are what `default_action = "allow"` opts out of.
    pub fn evaluate(
        &self,
        tool: &str,
        extraction: &Extraction,
        malformed_call: Option<&str>,
    ) -> Evaluation {
        let sensitive_hit = extraction
            .paths
            .iter()
            .find_map(|path| self.sensitive.matched_pattern(path));
        let sensitive = sensitive_hit.is_some();
        if let Some(pattern) = sensitive_hit {
            return Evaluation::deny(
                format!("sensitive_deny:{pattern}"),
                Some(format!("sensitive_deny:{pattern}")),
                true,
            );
        }
        if let Some(reason) = malformed_call {
            return Evaluation::deny(reason.to_string(), None, sensitive);
        }
        if !self.default_allow {
            if let Some(reason) = &extraction.malformed {
                return Evaluation::deny(reason.clone(), None, sensitive);
            }
            if let Some(reason) = &extraction.unrecognized {
                return Evaluation::deny(reason.clone(), None, sensitive);
            }
        }
        // Explicit deny rules.
        for rule in self.rules.iter().filter(|r| !r.allow && r.tool == tool) {
            let hits = match &rule.paths {
                None => true,
                Some(matcher) => extraction.paths.iter().any(|p| matcher.is_match(p)),
            };
            if hits {
                let matched = format!("deny_rule:{tool}");
                let reason = rule.reason.clone().unwrap_or_else(|| matched.clone());
                return Evaluation::deny(reason, Some(matched), sensitive);
            }
        }
        // Tool-only allow: matches regardless of arguments, subject
        // to the checks above (sensitive/malformed/unrecognized).
        if self
            .rules
            .iter()
            .any(|r| r.allow && r.tool == tool && r.paths.is_none())
        {
            return Evaluation::allow(
                format!("tool_only_allow:{tool}"),
                Some(format!("tool_only_allow:{tool}")),
                sensitive,
            );
        }
        // Path allow: every extracted path must be covered by the
        // union of this tool's allow path patterns.
        let allow_matchers: Vec<&GlobMatcher> = self
            .rules
            .iter()
            .filter(|r| r.allow && r.tool == tool)
            .filter_map(|r| r.paths.as_ref())
            .collect();
        if !extraction.paths.is_empty()
            && extraction
                .paths
                .iter()
                .all(|p| allow_matchers.iter().any(|m| m.is_match(p)))
        {
            return Evaluation::allow(
                format!("allow_rule:{tool}"),
                Some(format!("allow_rule:{tool}")),
                sensitive,
            );
        }
        if self.default_allow {
            return Evaluation::allow("default_allow".to_string(), None, sensitive);
        }
        if extraction.paths.is_empty() {
            let reason = if allow_matchers.is_empty() {
                "default_deny"
            } else {
                "no_recognized_path"
            };
            return Evaluation::deny(reason.to_string(), None, sensitive);
        }
        let uncovered = extraction
            .paths
            .iter()
            .find(|p| !allow_matchers.iter().any(|m| m.is_match(p)))
            .cloned()
            .unwrap_or_default();
        Evaluation::deny(format!("path_not_allowed:{uncovered}"), None, sensitive)
    }
}

fn compile_rule(rule: &RuleFile, base: &Path) -> Result<Rule> {
    if rule.tool.trim().is_empty() {
        anyhow::bail!("policy rule tool must not be empty");
    }
    let allow = match rule.action.as_str() {
        "allow" => true,
        "deny" => false,
        other => anyhow::bail!(
            "unknown action `{other}` for tool `{}` (expected allow or deny)",
            rule.tool
        ),
    };
    let (patterns, key) = if allow {
        if rule.deny_paths.is_some() {
            anyhow::bail!(
                "allow rule for `{}` must use allow_paths, not deny_paths",
                rule.tool
            );
        }
        if rule.reason.is_some() {
            anyhow::bail!("`reason` is only valid on deny rules (`{}`)", rule.tool);
        }
        (rule.allow_paths.as_ref(), "allow_paths")
    } else {
        if rule.allow_paths.is_some() {
            anyhow::bail!(
                "deny rule for `{}` must use deny_paths, not allow_paths",
                rule.tool
            );
        }
        (rule.deny_paths.as_ref(), "deny_paths")
    };
    let paths = match patterns {
        None => None,
        Some(patterns) => {
            if patterns.is_empty() {
                anyhow::bail!(
                    "{key} = [] for tool `{}` is a policy parse error;                      omit {key} entirely for a {} rule",
                    rule.tool,
                    if allow {
                        "tool-only allow"
                    } else {
                        "deny-outright"
                    }
                );
            }
            let mut entries = Vec::new();
            for pattern in patterns {
                if pattern.trim().is_empty() {
                    anyhow::bail!("empty pattern in {key} for tool `{}`", rule.tool);
                }
                let glob = normalize_rule_pattern(pattern, base).with_context(|| {
                    format!("invalid {key} pattern `{pattern}` for tool `{}`", rule.tool)
                })?;
                entries.push((pattern.clone(), glob));
            }
            // Allow/deny matching is case-sensitive on Unix and
            // case-insensitive on Windows (SPEC.md section 4.5).
            Some(
                GlobMatcher::new(&entries, cfg!(windows))
                    .with_context(|| format!("invalid {key} pattern for tool `{}`", rule.tool))?,
            )
        }
    };
    Ok(Rule {
        tool: rule.tool.clone(),
        allow,
        paths,
        reason: rule.reason.clone(),
    })
}

/// Sensitive-only evaluation for watch mode without a policy:
/// `sensitive_deny`, then malformed/unrecognized/malformed-call
/// checks. This is what flags `.env` in a first watch session
/// without flagging every not-yet-allowed tool (SPEC.md 4.4).
pub fn evaluate_sensitive_only(
    extraction: &Extraction,
    sensitive: &SensitiveMatcher,
    malformed_call: Option<&str>,
) -> Evaluation {
    let (reason, sensitive_flag) = evaluate_would_deny(extraction, sensitive);
    if let Some(reason) = reason {
        return Evaluation::deny(reason.clone(), Some(reason), sensitive_flag);
    }
    if let Some(reason) = malformed_call {
        return Evaluation::deny(reason.to_string(), None, sensitive_flag);
    }
    Evaluation::allow("no_sensitive_match".to_string(), None, sensitive_flag)
}

/// Normalize a raw path argument to absolute, `/`-separated form
/// (SPEC.md section 4.5). Relative paths resolve against `base`.
/// Returns `Err(())` for malformed shapes (empty, drive-relative
/// `C:foo`); the caller turns that into a would-deny reason.
pub fn normalize_path(raw: &str, base: &Path) -> Result<String, ()> {
    if raw.is_empty() || raw.len() > MAX_PATH_LEN || raw.chars().any(|c| c.is_control()) {
        // Empty, overlong, or containing NUL/control characters a
        // C-based server might truncate at (`.env\0` -> `.env`).
        return Err(());
    }
    let slashed = raw.replace('\\', "/");
    let slashed = strip_windows_verbatim(&slashed).into_owned();
    // `/C:/...` is the file-URI spelling of a drive path.
    let slashed = match slashed.strip_prefix('/') {
        Some(rest) if is_drive_absolute(rest) => rest.to_string(),
        _ => slashed,
    };
    let bytes = slashed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        if bytes.len() == 2 || bytes[2] != b'/' {
            // Drive-relative `C:foo` is ambiguous: malformed.
            return Err(());
        }
        let collapsed = collapse_absolute_form(&slashed);
        // On Windows the drive path is real and symlinks resolve;
        // off Windows it is a foreign form matched lexically (a
        // literal `C:` directory under the cwd must not hijack it).
        #[cfg(windows)]
        {
            return Ok(resolve_symlinks(&collapsed));
        }
        #[cfg(not(windows))]
        {
            return Ok(collapsed);
        }
    }
    let absolute = if slashed.starts_with('/') {
        // Rooted or UNC `//server/share/file`, matched in that form.
        collapse_absolute_form(&slashed)
    } else {
        let base_str = base_slash_string(base);
        collapse_absolute_form(&format!("{}/{slashed}", base_str.trim_end_matches('/')))
    };
    Ok(resolve_symlinks(&absolute))
}

/// Collapse `.` / `..` / duplicate separators lexically; result keeps
/// a leading `/` and never escapes above the root.
fn collapse_components(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for component in path.split('/') {
        match component {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    format!("/{}", parts.join("/"))
}

/// Resolve symlinks for the longest existing ancestor and append the
/// remaining components lexically (SPEC.md section 4.5). UNC paths
/// are left lexical off Windows, where they are a foreign form.
fn resolve_symlinks(absolute: &str) -> String {
    #[cfg(not(windows))]
    if absolute.starts_with("//")
        || is_drive_absolute(absolute)
        || (absolute.len() == 2
            && absolute.as_bytes()[0].is_ascii_alphabetic()
            && absolute.as_bytes()[1] == b':')
    {
        // Foreign Windows forms are matched lexically off Windows;
        // a literal `C:` directory under the cwd must not hijack
        // canonicalization of a drive path or pattern prefix.
        return absolute.to_string();
    }
    let mut candidate = PathBuf::from(absolute);
    let mut suffix: Vec<String> = Vec::new();
    loop {
        if candidate.file_name().is_none() {
            // Root (`/`, `C:/`): canonicalizing it on Windows
            // would rewrite a rooted path into the current drive's
            // form; the lexical form is what patterns write, and
            // any existing ancestor below the root already had its
            // chance to resolve.
            return absolute.to_string();
        }
        if let Ok(canonical) = std::fs::canonicalize(&candidate) {
            let slashed = canonical.to_string_lossy().replace('\\', "/");
            let mut result = strip_windows_verbatim(&slashed).into_owned();
            for part in suffix.iter().rev() {
                if !result.ends_with('/') {
                    result.push('/');
                }
                result.push_str(part);
            }
            return result;
        }
        match candidate.file_name() {
            Some(name) => {
                suffix.push(name.to_string_lossy().into_owned());
                if !candidate.pop() {
                    return absolute.to_string();
                }
            }
            None => return absolute.to_string(),
        }
    }
}

/// Percent-decode a `file://` URI path.
fn percent_decode(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hex = input.get(i + 1..i + 3).ok_or(())?;
            out.push(u8::from_str_radix(hex, 16).map_err(|_| ())?);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

/// What extraction found in one `tools/call` arguments value.
#[derive(Debug, Default)]
pub struct Extraction {
    pub paths: Vec<String>,
    pub path_args: Vec<String>,
    pub arg_keys: Vec<String>,
    pub redacted: bool,
    pub malformed: Option<String>,
    pub unrecognized: Option<String>,
}

/// Extract paths and redaction signals from `tools/call` arguments
/// per SPEC.md section 4.3.
pub fn extract(arguments: &Value, base: &Path, sensitive: &SensitiveMatcher) -> Extraction {
    let mut extraction = Extraction::default();
    if let Some(object) = arguments.as_object() {
        extraction.arg_keys = object.keys().cloned().collect();
    }
    let mut walker = Walker {
        base,
        sensitive,
        extraction: &mut extraction,
        seen_paths: HashSet::new(),
    };
    walker.walk_value(arguments, false, None);
    extraction
}

struct Walker<'a> {
    base: &'a Path,
    sensitive: &'a SensitiveMatcher,
    extraction: &'a mut Extraction,
    /// Dedup set for `extraction.paths`: a `paths` array with
    /// hundreds of thousands of entries must not make extraction
    /// quadratic via `Vec::contains`.
    seen_paths: HashSet<String>,
}

impl Walker<'_> {
    fn walk_value(&mut self, value: &Value, in_free_text: bool, array_key: Option<&str>) {
        match value {
            Value::Object(object) => {
                for (key, child) in object {
                    self.walk_entry(key, child, in_free_text);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.walk_value(item, in_free_text, array_key);
                }
            }
            Value::String(text) => {
                self.scan_string(text);
                // A path hiding in an array under an unrecognized
                // name (`{"targets": ["/etc/passwd"]}`) is the same
                // bypass as a plain string value.
                if let Some(key) = array_key
                    && self.extraction.unrecognized.is_none()
                    && self.is_path_like(text)
                {
                    self.extraction.unrecognized =
                        Some(format!("unrecognized_path_argument:{key}"));
                }
            }
            _ => {}
        }
    }

    fn walk_entry(&mut self, key: &str, value: &Value, in_free_text: bool) {
        if is_secret_key(key) || PAYLOAD_KEYS.contains(&key) {
            self.extraction.redacted = true;
        }
        if in_free_text || FREE_TEXT_KEYS.contains(&key) {
            self.scan_redaction_only(value);
            return;
        }
        if RECOGNIZED_PATH_ARGS.contains(&key) {
            self.extract_recognized(key, value);
            if !matches!(value, Value::String(_)) {
                self.scan_redaction_only(value);
            }
            return;
        }
        match value {
            Value::Object(_) => self.walk_value(value, false, None),
            Value::Array(_) => self.walk_value(value, false, Some(key)),
            Value::String(text) => {
                self.scan_string(text);
                if self.extraction.unrecognized.is_none() && self.is_path_like(text) {
                    self.extraction.unrecognized =
                        Some(format!("unrecognized_path_argument:{key}"));
                }
            }
            _ => {}
        }
    }

    fn extract_recognized(&mut self, key: &str, value: &Value) {
        let is_uri = URI_ARGS.contains(&key);
        match value {
            Value::String(text) => self.extract_one(key, text, is_uri),
            Value::Array(items) => {
                if items.iter().all(|item| item.is_string()) {
                    for item in items {
                        if let Some(text) = item.as_str() {
                            self.extract_one(key, text, is_uri);
                        }
                    }
                } else {
                    self.mark_malformed(key);
                }
            }
            _ => self.mark_malformed(key),
        }
    }

    fn extract_one(&mut self, key: &str, raw: &str, is_uri: bool) {
        let path_text: String = if is_uri {
            match parse_file_uri(raw) {
                FileUri::Path(path) => path,
                FileUri::NonFile => return,
                FileUri::Malformed => {
                    self.mark_malformed(key);
                    return;
                }
            }
        } else {
            raw.to_string()
        };
        match normalize_path(&path_text, self.base) {
            Ok(normalized) => {
                if self.seen_paths.insert(normalized.clone()) {
                    self.extraction.paths.push(normalized);
                }
                if !self.extraction.path_args.iter().any(|k| k == key) {
                    self.extraction.path_args.push(key.to_string());
                }
            }
            Err(()) => self.mark_malformed(key),
        }
    }

    fn mark_malformed(&mut self, key: &str) {
        if self.extraction.malformed.is_none() {
            self.extraction.malformed = Some(format!("malformed_path_argument:{key}"));
        }
    }

    /// Path-like per SPEC.md section 4.3: absolute path, `../`
    /// traversal, `file://` URI, or a value matching `sensitive_deny`
    /// once normalized.
    fn is_path_like(&self, text: &str) -> bool {
        let trimmed = text.trim();
        let lower = trimmed.to_ascii_lowercase();
        if trimmed.starts_with('/')
            || trimmed.starts_with("\\\\")
            || (trimmed.len() >= 3
                && trimmed.as_bytes()[0].is_ascii_alphabetic()
                && trimmed.as_bytes()[1] == b':'
                && matches!(trimmed.as_bytes()[2], b'/' | b'\\'))
            || lower.starts_with("file://")
            || trimmed == ".."
            || trimmed.starts_with("../")
            || trimmed.starts_with("..\\")
            || trimmed.contains("/../")
            || trimmed.contains("\\..\\")
        {
            return true;
        }
        match normalize_path(trimmed, self.base) {
            Ok(normalized) => self.sensitive.is_sensitive(&normalized),
            Err(()) => false,
        }
    }

    fn scan_redaction_only(&mut self, value: &Value) {
        match value {
            Value::Object(object) => {
                for (key, child) in object {
                    if is_secret_key(key) || PAYLOAD_KEYS.contains(&key.as_str()) {
                        self.extraction.redacted = true;
                    }
                    self.scan_redaction_only(child);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.scan_redaction_only(item);
                }
            }
            Value::String(text) => self.scan_string(text),
            _ => {}
        }
    }

    fn scan_string(&mut self, text: &str) {
        if text.len() > LARGE_VALUE_LEN || contains_secret_marker(text) {
            self.extraction.redacted = true;
        }
    }
}

enum FileUri {
    Path(String),
    NonFile,
    Malformed,
}

fn parse_file_uri(raw: &str) -> FileUri {
    // URI schemes are case-insensitive: `FILE:///etc/passwd` is a
    // file URI a server may well honour, so it must be extracted
    // (and judged) as one, not waved through as a network URI.
    let lower = raw.to_ascii_lowercase();
    let Some(rest) = lower
        .strip_prefix("file://")
        .map(|_| &raw["file://".len()..])
    else {
        if lower.starts_with("file:") {
            return FileUri::Malformed;
        }
        return FileUri::NonFile;
    };
    let (host, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, ""),
    };
    if !host.is_empty() && !host.eq_ignore_ascii_case("localhost") {
        return FileUri::Malformed;
    }
    match percent_decode(path) {
        Ok(decoded) if !decoded.is_empty() => FileUri::Path(decoded),
        _ => FileUri::Malformed,
    }
}

fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    SECRET_KEY_FRAGMENTS.iter().any(|f| lower.contains(f))
}

fn contains_secret_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "api_key=",
        "api_key:",
        "apikey=",
        "token=",
        "secret=",
        "password=",
        "authorization:",
        "bearer ",
        "sk-",
        "-----begin",
    ];
    MARKERS.iter().any(|marker| lower.contains(marker))
}

/// Watch-mode would-deny evaluation (SPEC.md section 4.4, stage 3
/// slice): `sensitive_deny` first, then malformed, then
/// unrecognized path-like. Returns `(would_deny_reason, sensitive)`.
pub fn evaluate_would_deny(
    extraction: &Extraction,
    sensitive: &SensitiveMatcher,
) -> (Option<String>, bool) {
    for path in &extraction.paths {
        if let Some(pattern) = sensitive.matched_pattern(path) {
            return (Some(format!("sensitive_deny:{pattern}")), true);
        }
    }
    if let Some(reason) = &extraction.malformed {
        return (Some(reason.clone()), false);
    }
    if let Some(reason) = &extraction.unrecognized {
        return (Some(reason.clone()), false);
    }
    (None, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn matcher() -> SensitiveMatcher {
        SensitiveMatcher::with_defaults().expect("defaults compile")
    }

    #[test]
    fn normalize_collapses_traversal_and_separators() {
        let base = Path::new("/project");
        assert_eq!(
            normalize_path("src/../.env", base).expect("ok"),
            "/project/.env"
        );
        assert_eq!(
            normalize_path("./src//main.rs", base).expect("ok"),
            "/project/src/main.rs"
        );
        // macOS canonicalizes /etc to /private/etc via symlink resolution.
        let etc_passwd = if cfg!(target_os = "macos") {
            "/private/etc/passwd"
        } else {
            "/etc/passwd"
        };
        assert_eq!(
            normalize_path("/etc/../etc/passwd", base).expect("ok"),
            etc_passwd
        );
        assert_eq!(
            normalize_path("../outside.txt", base).expect("ok"),
            "/outside.txt"
        );
        assert_eq!(
            normalize_path("src\\win.rs", base).expect("ok"),
            "/project/src/win.rs"
        );
    }

    #[test]
    fn normalize_windows_shapes() {
        let base = Path::new("/project");
        assert_eq!(
            normalize_path("C:\\project\\src", base).expect("ok"),
            "C:/project/src"
        );
        assert_eq!(
            normalize_path("\\\\server\\share\\file", base).expect("ok"),
            "//server/share/file"
        );
        assert!(normalize_path("C:foo", base).is_err(), "drive-relative");
        assert!(normalize_path("", base).is_err(), "empty");
    }

    #[cfg(unix)]
    #[test]
    fn normalize_resolves_symlink_to_sensitive_file() {
        let dir = std::env::temp_dir().join(format!("mcp-lurk-policy-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let dir = std::fs::canonicalize(&dir).expect("canonical temp");
        std::fs::write(dir.join(".env"), "SECRET=1").expect("env file");
        std::os::unix::fs::symlink(dir.join(".env"), dir.join("innocent.txt")).expect("symlink");
        let normalized = normalize_path("innocent.txt", &dir).expect("ok");
        assert_eq!(normalized, dir.join(".env").display().to_string());
        assert!(matcher().is_sensitive(&normalized));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sensitive_matching_case_insensitive_separator_aware() {
        let m = matcher();
        assert!(m.is_sensitive("/project/.env"));
        assert!(m.is_sensitive("/project/.ENV"));
        assert!(m.is_sensitive("/project/.env.local"));
        assert!(m.is_sensitive("/home/u/.ssh"));
        assert!(m.is_sensitive("/home/u/.ssh/id_rsa"));
        assert!(m.is_sensitive("/home/u/keys/server.PEM"));
        assert!(m.is_sensitive("/home/u/.aws/credentials"));
        assert!(!m.is_sensitive("/project/src/main.rs"));
        assert!(!m.is_sensitive("/project/env"));
        assert!(!m.is_sensitive("/project/.environment"));
        assert_eq!(m.matched_pattern("/project/.env"), Some("**/.env"));
    }

    #[test]
    fn extract_recognized_nested_and_arrays() {
        let args = json!({
            "edits": [{"filePath": "src/a.rs"}, {"path": "src/b.rs"}],
            "paths": ["docs/x.md", "docs/y.md"],
            "text": "hello /etc/passwd",
        });
        let ex = extract(&args, Path::new("/project"), &matcher());
        assert_eq!(
            ex.paths,
            vec![
                "/project/src/a.rs",
                "/project/src/b.rs",
                "/project/docs/x.md",
                "/project/docs/y.md",
            ]
        );
        assert_eq!(ex.path_args, vec!["filePath", "path", "paths"]);
        assert_eq!(ex.arg_keys, vec!["edits", "paths", "text"]);
        assert!(ex.malformed.is_none());
        assert!(ex.unrecognized.is_none(), "free-text text is exempt");
    }

    #[test]
    fn extract_malformed_unrecognized_uri() {
        let m = matcher();
        let base = Path::new("/project");
        let ex = extract(&json!({"path": 42}), base, &m);
        assert_eq!(
            ex.malformed.as_deref(),
            Some("malformed_path_argument:path")
        );
        let ex = extract(&json!({"path": ""}), base, &m);
        assert!(ex.malformed.is_some());
        let ex = extract(&json!({"paths": ["a.rs", 7]}), base, &m);
        assert!(ex.malformed.is_some());
        let ex = extract(
            &json!({"path": "src/a.rs", "target": "/etc/passwd"}),
            base,
            &m,
        );
        assert_eq!(
            ex.unrecognized.as_deref(),
            Some("unrecognized_path_argument:target")
        );
        let ex = extract(&json!({"whatever": ".env"}), base, &m);
        assert!(ex.unrecognized.is_some());
        let ex = extract(&json!({"uri": "file:///project/src/a%20b.rs"}), base, &m);
        assert_eq!(ex.paths, vec!["/project/src/a b.rs"]);
        let ex = extract(&json!({"uri": "https://example.com/x"}), base, &m);
        assert!(ex.paths.is_empty() && ex.malformed.is_none());
        let ex = extract(&json!({"uri": "file://evil.example/etc/passwd"}), base, &m);
        assert!(ex.malformed.is_some());
    }

    #[test]
    fn extract_redaction_signals() {
        let m = matcher();
        let base = Path::new("/project");
        assert!(
            extract(
                &json!({"path": "src/lib.rs", "api_key": "sk-test123"}),
                base,
                &m
            )
            .redacted
        );
        assert!(
            extract(
                &json!({"path": "src/lib.rs", "content": "API_KEY=sk-test123"}),
                base,
                &m
            )
            .redacted
        );
        assert!(!extract(&json!({"path": "src/lib.rs", "text": "hello"}), base, &m).redacted);
        assert!(extract(&json!({"note": "x".repeat(2000)}), base, &m).redacted);
    }

    #[test]
    fn would_deny_priority_sensitive_first() {
        let m = matcher();
        let ex = extract(
            &json!({"path": ".env", "target": "/etc/passwd"}),
            Path::new("/project"),
            &m,
        );
        let (reason, sensitive) = evaluate_would_deny(&ex, &m);
        assert!(sensitive);
        assert_eq!(reason.as_deref(), Some("sensitive_deny:**/.env"));
        let ex = extract(&json!({"path": "src/main.rs"}), Path::new("/project"), &m);
        assert_eq!(evaluate_would_deny(&ex, &m), (None, false));
    }
    const TEST_POLICY: &str = r#"
version = 1
server = "filesystem"
default_action = "deny"
sensitive_deny = ["**/.env", "**/*.pem"]

[[rules]]
tool = "read_file"
action = "allow"
allow_paths = ["./src/**", "./README.md"]

[[rules]]
tool = "read_file"
action = "allow"
allow_paths = ["./docs/**"]

[[rules]]
tool = "write_file"
action = "allow"
allow_paths = ["./src/**"]

[[rules]]
tool = "write_file"
action = "deny"
deny_paths = ["./src/generated/**"]
reason = "generated code is read-only"

[[rules]]
tool = "delete_file"
action = "deny"

[[rules]]
tool = "get_weather"
action = "allow"
"#;

    fn test_policy() -> Policy {
        Policy::parse(TEST_POLICY, Path::new("/project")).expect("policy parses")
    }

    fn evaluate(policy: &Policy, tool: &str, args: serde_json::Value) -> Evaluation {
        let extraction = extract(&args, Path::new("/project"), policy.sensitive());
        policy.evaluate(tool, &extraction, None)
    }

    #[test]
    fn policy_evaluation_order_and_reasons() {
        let policy = test_policy();
        // Allow via union of two read_file path rules.
        let ev = evaluate(
            &policy,
            "read_file",
            json!({"paths": ["src/main.rs", "docs/guide.md", "README.md"]}),
        );
        assert!(ev.allowed, "{ev:?}");
        assert_eq!(ev.reason, "allow_rule:read_file");
        // Directory itself matches ./src/**.
        assert!(evaluate(&policy, "read_file", json!({"path": "src"})).allowed);
        // Sensitive beats everything, including tool-only allow.
        let ev = evaluate(&policy, "get_weather", json!({"path": ".env"}));
        assert!(!ev.allowed && ev.sensitive);
        assert_eq!(ev.reason, "sensitive_deny:**/.env");
        // Explicit deny_paths beats the write allow rule.
        let ev = evaluate(
            &policy,
            "write_file",
            json!({"path": "src/generated/code.rs"}),
        );
        assert!(!ev.allowed);
        assert_eq!(ev.reason, "generated code is read-only");
        assert_eq!(ev.matched_rule.as_deref(), Some("deny_rule:write_file"));
        // Outright deny rule.
        let ev = evaluate(&policy, "delete_file", json!({"path": "src/main.rs"}));
        assert!(!ev.allowed);
        assert_eq!(ev.reason, "deny_rule:delete_file");
        // Tool-only allow for a non-filesystem tool.
        assert!(evaluate(&policy, "get_weather", json!({"city": "Jakarta"})).allowed);
        // Fail-closed: no path, uncovered path, unknown tool.
        let ev = evaluate(&policy, "read_file", json!({"text": "hi"}));
        assert_eq!(ev.reason, "no_recognized_path");
        let ev = evaluate(&policy, "read_file", json!({"path": "etc/passwd"}));
        assert_eq!(ev.reason, "path_not_allowed:/project/etc/passwd");
        let ev = evaluate(&policy, "mystery", json!({"path": "src/main.rs"}));
        assert_eq!(ev.reason, "path_not_allowed:/project/src/main.rs");
        let ev = evaluate(&policy, "mystery", json!({"text": "hi"}));
        assert_eq!(ev.reason, "default_deny");
        // Malformed/unrecognized deny even with an allowed path.
        let ev = evaluate(
            &policy,
            "read_file",
            json!({"path": "src/main.rs", "target": "/etc/passwd"}),
        );
        assert!(!ev.allowed);
        assert_eq!(ev.reason, "unrecognized_path_argument:target");
    }

    #[test]
    fn policy_default_allow_opts_out_of_fail_closed_only() {
        let policy = Policy::parse(
            "version = 1\ndefault_action = \"allow\"\nsensitive_deny = [\"**/.env\"]\n",
            Path::new("/project"),
        )
        .expect("policy parses");
        assert!(policy.default_allow);
        assert!(evaluate(&policy, "anything", json!({"text": "hi"})).allowed);
        assert!(evaluate(&policy, "read_file", json!({"path": 42})).allowed);
        let ev = evaluate(&policy, "read_file", json!({"path": ".env"}));
        assert!(!ev.allowed && ev.sensitive);
        // Protocol-malformed calls still deny.
        let extraction = extract(&json!({}), Path::new("/project"), policy.sensitive());
        let ev = policy.evaluate("", &extraction, Some("malformed_tools_call:missing_name"));
        assert!(!ev.allowed);
    }

    #[test]
    fn policy_parser_rejects_invalid_shapes() {
        let base = Path::new("/project");
        for (label, text) in [
            ("missing version", "default_action = \"deny\"\n"),
            ("bad version", "version = 2\n"),
            ("unknown field", "version = 1\ndefualt_action = \"deny\"\n"),
            ("bad default", "version = 1\ndefault_action = \"maybe\"\n"),
            (
                "empty allow_paths",
                "version = 1\n[[rules]]\ntool = \"r\"\naction = \"allow\"\nallow_paths = []\n",
            ),
            (
                "empty deny_paths",
                "version = 1\n[[rules]]\ntool = \"r\"\naction = \"deny\"\ndeny_paths = []\n",
            ),
            (
                "bad glob",
                "version = 1\n[[rules]]\ntool = \"r\"\naction = \"allow\"\nallow_paths = [\"[unclosed\"]\n",
            ),
            (
                "bad sensitive glob",
                "version = 1\nsensitive_deny = [\"[unclosed\"]\n",
            ),
            (
                "wrong paths key",
                "version = 1\n[[rules]]\ntool = \"r\"\naction = \"allow\"\ndeny_paths = [\"./src/**\"]\n",
            ),
            (
                "reason on allow",
                "version = 1\n[[rules]]\ntool = \"r\"\naction = \"allow\"\nreason = \"because\"\n",
            ),
            (
                "bad action",
                "version = 1\n[[rules]]\ntool = \"r\"\naction = \"audit\"\n",
            ),
            (
                "empty tool",
                "version = 1\n[[rules]]\ntool = \"\"\naction = \"allow\"\n",
            ),
            (
                "unknown rule field",
                "version = 1\n[[rules]]\ntool = \"r\"\naction = \"allow\"\npaths = [\"./src/**\"]\n",
            ),
        ] {
            assert!(
                Policy::parse(text, base).is_err(),
                "{label} must be a parse error"
            );
        }
        // Minimal valid policy: defaults apply.
        let policy = Policy::parse("version = 1\n", base).expect("minimal policy");
        assert!(!policy.default_allow);
        assert!(policy.sensitive().is_sensitive("/project/.env"));
        // Explicit empty sensitive_deny means no sensitive patterns.
        let policy =
            Policy::parse("version = 1\nsensitive_deny = []\n", base).expect("empty sensitive");
        assert!(!policy.sensitive().is_sensitive("/project/.env"));
    }

    #[test]
    fn shipped_preset_parses_and_evaluates() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/presets/filesystem-basic.toml");
        let policy = Policy::load(Path::new(path), Path::new("/project")).expect("preset loads");
        assert_eq!(policy.server.as_deref(), Some("filesystem"));
        assert!(evaluate(&policy, "read_file", json!({"path": "src/main.rs"})).allowed);
        assert!(evaluate(&policy, "read_file", json!({"path": "Cargo.toml"})).allowed);
        assert!(!evaluate(&policy, "write_file", json!({"path": "docs/x.md"})).allowed);
        assert!(!evaluate(&policy, "read_file", json!({"path": ".env"})).allowed);
        assert!(evaluate(&policy, "list_directory", json!({"path": "."})).allowed);
    }

    #[test]
    fn rule_glob_semantics_star_vs_globstar() {
        let policy = Policy::parse(
            "version = 1\n[[rules]]\ntool = \"read_file\"\naction = \"allow\"\n\
             allow_paths = [\"./src/*\", \"./deep/**\"]\n",
            Path::new("/project"),
        )
        .expect("policy parses");
        assert!(evaluate(&policy, "read_file", json!({"path": "src/main.rs"})).allowed);
        assert!(
            !evaluate(&policy, "read_file", json!({"path": "src/nested/main.rs"})).allowed,
            "* must not cross /"
        );
        assert!(
            evaluate(&policy, "read_file", json!({"path": "deep/a/b/c.rs"})).allowed,
            "** crosses separators"
        );
    }

    #[test]
    fn extraction_closes_array_windows_and_uri_bypasses() {
        let m = matcher();
        let base = Path::new("/project");
        // Path hiding in an array under an unrecognized name.
        let ex = extract(
            &json!({"path": "src/main.rs", "targets": ["/etc/passwd"]}),
            base,
            &m,
        );
        assert_eq!(
            ex.unrecognized.as_deref(),
            Some("unrecognized_path_argument:targets")
        );
        // Windows absolute path under an unrecognized name.
        let ex = extract(&json!({"target": "C:\\Windows\\win.ini"}), base, &m);
        assert!(ex.unrecognized.is_some());
        let ex = extract(&json!({"target": "\\\\server\\share\\file"}), base, &m);
        assert!(ex.unrecognized.is_some());
        // Uppercase FILE scheme is still a file URI.
        let ex = extract(&json!({"uri": "FILE:///project/.env"}), base, &m);
        assert_eq!(ex.paths, vec!["/project/.env"]);
        assert!(m.is_sensitive(&ex.paths[0]));
        // Control characters (NUL truncation bait) are malformed.
        let ex = extract(&json!({"path": ".env\u{0}"}), base, &m);
        assert!(ex.malformed.is_some());
        // Windows trailing dot / ADS variants of sensitive files.
        assert!(m.is_sensitive("/project/.env."));
        assert!(m.is_sensitive("/project/.env:stream"));
        assert!(m.is_sensitive("/project/.env "));
    }

    #[test]
    fn sensitive_relative_pattern_resolves_against_base() {
        let policy = Policy::parse(
            "version = 1\nsensitive_deny = [\"secrets/**\", \"*.key\"]\n",
            Path::new("/project"),
        )
        .expect("policy parses");
        assert!(
            policy
                .sensitive()
                .is_sensitive("/project/secrets/token.txt")
        );
        assert!(!policy.sensitive().is_sensitive("/other/secrets/token.txt"));
        assert!(policy.sensitive().is_sensitive("/anywhere/deep/server.key"));
    }

    #[test]
    fn normalize_windows_verbatim_and_file_uri_drive() {
        let base = Path::new("/project");
        // Verbatim/device prefixes canonicalize() produces on
        // Windows must not leak into the matched form.
        assert_eq!(
            normalize_path(r"\\?\C:\project\src\main.rs", base).expect("ok"),
            "C:/project/src/main.rs"
        );
        assert_eq!(
            normalize_path(r"\\?\UNC\server\share\file.txt", base).expect("ok"),
            "//server/share/file.txt"
        );
        assert_eq!(
            normalize_path(r"\\.\C:\project\.env", base).expect("ok"),
            "C:/project/.env"
        );
        // A verbatim base directory (from canonicalize) resolves
        // relative paths into plain drive form.
        assert_eq!(
            normalize_path("src/main.rs", Path::new(r"\\?\C:\project")).expect("ok"),
            "C:/project/src/main.rs"
        );
        // file:///C:/... is the standard Windows file URI shape.
        let ex = extract(&json!({"uri": "file:///C:/project/.env"}), base, &matcher());
        assert_eq!(ex.paths, vec!["C:/project/.env"]);
        assert!(matcher().is_sensitive(&ex.paths[0]));
    }

    #[test]
    fn glob_metacharacters_in_base_dir_do_not_widen_allow() {
        // The base directory is literal text injected into the
        // compiled glob; a `*` in its name must match only itself,
        // never act as a wildcard over sibling directories.
        let base = Path::new("/tmp/a*/project");
        let policy = Policy::parse(
            "version = 1\n[[rules]]\ntool = \"read_file\"\naction = \"allow\"\n\
             allow_paths = [\"./src/**\"]\n",
            base,
        )
        .expect("policy parses");
        let extraction = extract(
            &json!({"path": "/tmp/ax/project/src/main.rs"}),
            base,
            policy.sensitive(),
        );
        assert!(
            !policy.evaluate("read_file", &extraction, None).allowed,
            "base-dir wildcard must not widen the allow rule"
        );
        let extraction = extract(&json!({"path": "src/main.rs"}), base, policy.sensitive());
        assert!(policy.evaluate("read_file", &extraction, None).allowed);
    }

    #[test]
    fn overlong_path_is_malformed_not_a_hang() {
        let base = Path::new("/project");
        let deep = format!("/{}", "a/".repeat(40_000));
        assert!(normalize_path(&deep, base).is_err());
        let ex = extract(&json!({"path": deep}), base, &matcher());
        assert!(ex.malformed.is_some());
    }
}
