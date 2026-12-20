//! Event log (`events.jsonl`) records and secret redaction.
//!
//! SPEC.md section 4.4: one JSON object per `tools/call`,
//! metadata only (`arg_keys`, never raw values), with the actual
//! `decision` kept separate from `would_deny` so watch-mode logs
//! still flag accesses enforce mode would block. The log is
//! append-only; opening it creates parent directories and, on Unix,
//! the file with `0600` permissions because it records the user's
//! file-access activity.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use serde::Serialize;
use serde_json::Value;

use crate::policy::{
    Evaluation, Extraction, Policy, SensitiveMatcher, evaluate_sensitive_only, extract,
};

/// The outcome actually applied to a `tools/call` (SPEC.md section
/// 2). In watch mode this is always `Allow`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Decision {
    Allow,
    Deny,
}

/// One `events.jsonl` record (SPEC.md section 4.4 field order).
#[derive(Debug, Serialize)]
pub struct Event {
    pub ts: String,
    pub server: String,
    pub tool: String,
    pub paths: Vec<String>,
    pub arg_keys: Vec<String>,
    pub path_args: Vec<String>,
    pub redacted: bool,
    pub sensitive: bool,
    pub decision: Decision,
    pub would_deny: bool,
    pub reason: String,
    pub would_deny_reason: Option<String>,
}

/// The evaluated outcome of one `tools/call`, ready to log and to
/// act on: in enforce mode `allowed` decides forwarding vs the
/// synthetic `-32001` error; in watch mode it only feeds
/// `would_deny` and the call is always forwarded.
pub struct CallOutcome {
    pub event: Event,
    pub allowed: bool,
    pub reason: String,
    pub matched_rule: Option<String>,
    pub tool: String,
}

/// Evaluate one `tools/call` params value and build its event.
/// With a `policy`, evaluation is the full section 4.2-4.3 engine;
/// without one (first watch session) it is the sensitive-only
/// check. Watch mode blocks nothing: `decision` is always `allow`
/// with reason `watch_mode`, and the evaluation result lives in
/// `would_deny`. Enforce mode records the evaluation as the actual
/// decision, with `would_deny` mirroring it (SPEC.md section 4.4).
pub fn evaluate_call(
    server: &str,
    params: &Value,
    base: &Path,
    sensitive: &SensitiveMatcher,
    policy: Option<&Policy>,
    enforce: bool,
) -> CallOutcome {
    let tool = params
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let empty = Value::Object(Default::default());
    let arguments = params.get("arguments").unwrap_or(&empty);
    let malformed_call = if tool.is_empty() {
        Some("malformed_tools_call:missing_name")
    } else if !arguments.is_object() {
        Some("malformed_tools_call:arguments_not_object")
    } else {
        None
    };
    let extraction: Extraction = if arguments.is_object() {
        extract(arguments, base, sensitive)
    } else {
        Extraction::default()
    };
    let evaluation: Evaluation = match policy {
        Some(policy) => policy.evaluate(&tool, &extraction, malformed_call),
        None => evaluate_sensitive_only(&extraction, sensitive, malformed_call),
    };
    let (decision, reason) = if enforce {
        (
            if evaluation.allowed {
                Decision::Allow
            } else {
                Decision::Deny
            },
            evaluation.reason.clone(),
        )
    } else {
        (Decision::Allow, "watch_mode".to_string())
    };
    let event = Event {
        ts: format_timestamp_utc(SystemTime::now()),
        server: server.to_string(),
        tool: tool.clone(),
        paths: extraction.paths,
        arg_keys: extraction.arg_keys,
        path_args: extraction.path_args,
        redacted: extraction.redacted,
        sensitive: evaluation.sensitive,
        decision,
        would_deny: !evaluation.allowed,
        reason,
        would_deny_reason: if evaluation.allowed {
            None
        } else {
            Some(evaluation.reason.clone())
        },
    };
    CallOutcome {
        event,
        allowed: evaluation.allowed,
        reason: evaluation.reason,
        matched_rule: evaluation.matched_rule,
        tool,
    }
}

/// Append-only JSONL event log writer. Each event is flushed as it
/// is written so a killed proxy does not lose recorded activity.
pub struct EventLog {
    path: PathBuf,
    writer: BufWriter<File>,
}

impl EventLog {
    /// Open (creating parent directories and the file if needed) in
    /// append mode. Failure is an error the caller treats as
    /// fail-fast: watch mode that silently records nothing would be
    /// a lie.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("failed to create event log directory {}", parent.display())
            })?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options
            .open(path)
            .with_context(|| format!("failed to open event log {}", path.display()))?;
        // `mode(0o600)` only applies at creation; a pre-existing
        // log (created by hand, restored from backup) could be
        // world-readable while recording file-access activity.
        // Tighten it on every open.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .with_context(|| {
                    format!(
                        "failed to restrict event log permissions {}",
                        path.display()
                    )
                })?;
        }
        Ok(Self {
            path: path.to_path_buf(),
            writer: BufWriter::new(file),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn append(&mut self, event: &Event) -> Result<()> {
        let line = serde_json::to_string(event).context("failed to serialize event")?;
        self.writer
            .write_all(line.as_bytes())
            .and_then(|()| self.writer.write_all(b"\n"))
            .and_then(|()| self.writer.flush())
            .with_context(|| format!("failed to write event log {}", self.path.display()))
    }
}

/// Format a `SystemTime` as ISO-8601 UTC (`2026-12-20T09:14:02Z`)
/// without a date/time dependency. Times before the Unix epoch
/// (clock skew) clamp to the epoch.
pub fn format_timestamp_utc(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0) as i64;
    format_unix_utc(secs)
}

fn format_unix_utc(secs: i64) -> String {
    let days = secs.div_euclid(86_400);
    let day_secs = secs.rem_euclid(86_400);
    let (hour, minute, second) = (day_secs / 3600, (day_secs % 3600) / 60, day_secs % 60);
    // Civil-from-days algorithm (Howard Hinnant), public domain math.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_known_values() {
        assert_eq!(format_unix_utc(0), "1970-01-01T00:00:00Z");
        // Independently computed with `date -u`.
        assert_eq!(format_unix_utc(951_868_799), "2000-02-29T23:59:59Z");
        assert_eq!(format_unix_utc(1_797_758_042), "2026-12-20T09:14:02Z");
    }

    #[test]
    fn watch_event_shape_and_would_deny_split() {
        let sensitive = SensitiveMatcher::with_defaults().expect("defaults");
        let params = serde_json::json!({
            "name": "read_file",
            "arguments": {"path": ".env", "api_key": "sk-test123"},
        });
        let outcome = evaluate_call(
            "filesystem",
            &params,
            Path::new("/project"),
            &sensitive,
            None,
            false,
        );
        let event = outcome.event;
        let value = serde_json::to_value(&event).expect("serialize");
        assert_eq!(value["decision"], "allow");
        assert_eq!(value["reason"], "watch_mode");
        assert_eq!(value["would_deny"], true);
        assert_eq!(value["sensitive"], true);
        assert_eq!(value["redacted"], true);
        assert_eq!(value["paths"], serde_json::json!(["/project/.env"]));
        let text = serde_json::to_string(&event).expect("serialize");
        assert!(!text.contains("sk-test123"), "secret in event: {text}");
    }
}
