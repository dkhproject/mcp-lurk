//! mcp-lurk — learn first, lock later.
//!
//! Stage 5: `run` is a stdio proxy (see `proxy.rs`); `--mode watch`
//! records `tools/call` events to `events.jsonl` and blocks
//! nothing, `--mode enforce` evaluates each `tools/call` against
//! `policy.toml` and blocks denied calls with a synthetic `-32001`
//! error, and `review` turns observed events into a reviewed
//! `policy.toml` via interactive `[y/N]` prompts — the full
//! watch -> review -> enforce loop.
//!
//! stdout is sacred while proxying (see `AGENTS.md`): the only
//! bytes on stdout are the child server's own stdout bytes and
//! synthetic deny errors. Diagnostics go to stderr; clap's
//! `--help` / `--version` are never reachable while proxying.
//! `review` is a human terminal command, so its prompts and
//! summaries deliberately go to stdout.

/// Best-effort diagnostic to stderr. Unlike `eprintln!`, which
/// panics when stderr cannot be written (closed pipe, `/dev/full`),
/// a failed diagnostic must never take the proxy down or orphan
/// the child: it is dropped silently. Stdout is never touched.
macro_rules! diag {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}

mod event;
mod policy;
mod proxy;
mod review;

use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

/// Learn first, lock later: watch MCP tool calls, review them, then
/// enforce a policy. (Stage 5: watch, review, and enforce all work.)
#[derive(Debug, Parser)]
#[command(
    name = "mcp-lurk",
    version,
    about = "Learn first, lock later (stage 5: watch + review + enforce work)",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Proxy a child MCP server over stdio. Without `--mode` this is
    /// plain passthrough (no log). With `--mode watch`, bytes are
    /// forwarded unchanged, nothing is blocked, and each tools/call
    /// is recorded to the event log. With `--mode enforce`, each
    /// tools/call is evaluated against the policy and denied calls
    /// are blocked with a synthetic -32001 error.
    Run(RunArgs),
    /// Turn observed events into a policy via interactive [y/N]
    /// prompts. Never proposes broader access than observed,
    /// never proposes allowing a sensitive path, and every prompt
    /// defaults to No (q cancels without writing).
    Review(ReviewArgs),
}

/// Operating mode for `mcp-lurk run` (SPEC.md section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Mode {
    /// Observation only: record tools/call events, block nothing.
    Watch,
    /// Guarded: evaluate each tools/call against the policy and
    /// block denied calls.
    Enforce,
}

#[derive(Debug, clap::Args)]
struct RunArgs {
    /// Watch (record only) or enforce (block by policy). Omitted
    /// means plain passthrough with no event log.
    #[arg(long, value_enum)]
    mode: Option<Mode>,
    /// Policy file path (default: .mcp-lurk/policy.toml).
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Event log path (default: .mcp-lurk/events.jsonl).
    #[arg(long)]
    log: Option<PathBuf>,
    /// Server name recorded in events (default: child command name).
    #[arg(long)]
    name: Option<String>,
    /// Base directory relative paths resolve against
    /// (default: mcp-lurk's working directory).
    #[arg(long)]
    cwd: Option<PathBuf>,
    /// Child MCP server command and its arguments, after `--`.
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

#[derive(Debug, clap::Args)]
struct ReviewArgs {
    /// Event log path (default: .mcp-lurk/events.jsonl).
    #[arg(long)]
    log: Option<PathBuf>,
    /// Policy file to write (default: .mcp-lurk/policy.toml).
    #[arg(long)]
    policy: Option<PathBuf>,
    /// Preset to start from (a policy.toml under presets/); its
    /// rules become proposals that still need individual [y/N]
    /// approval, and its sensitive_deny patterns are merged in.
    #[arg(long)]
    preset: Option<PathBuf>,
    /// Server to review when the log contains several; a policy
    /// covers one server, so review refuses to guess.
    #[arg(long)]
    server: Option<String>,
    /// Base directory observed paths are made relative to
    /// (default: mcp-lurk's working directory; match the --cwd
    /// used in watch/enforce).
    #[arg(long)]
    cwd: Option<PathBuf>,
}

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Command::Run(args) => run(args).await,
        Command::Review(args) => review_command(args),
    };
    // Exit explicitly instead of returning from main: the stdin
    // forwarding task reads via Tokio's blocking pool, and a read
    // blocked on a still-open client pipe cannot be cancelled — it
    // would hang runtime shutdown long after the child is reaped and
    // all output drained. Everything is flushed by the proxy before
    // it returns, so exiting here loses nothing.
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    std::process::exit(code);
}

async fn run(args: RunArgs) -> i32 {
    let mode = match args.mode {
        Some(Mode::Watch) => match build_watch_config(&args) {
            Ok(config) => proxy::ProxyMode::Watch(config),
            Err(error) => {
                diag!("mcp-lurk: {error:#}");
                return 1;
            }
        },
        Some(Mode::Enforce) => match build_enforce_config(&args) {
            Ok(config) => proxy::ProxyMode::Enforce(config),
            Err(error) => {
                diag!("mcp-lurk: {error:#}");
                return 1;
            }
        },
        None => {
            // Plain passthrough: say which watch/enforce-only flags
            // are being ignored rather than silently dropping them.
            let mut unused: Vec<&str> = Vec::new();
            if args.policy.is_some() {
                unused.push("--policy");
            }
            if args.log.is_some() {
                unused.push("--log");
            }
            if args.name.is_some() {
                unused.push("--name");
            }
            if args.cwd.is_some() {
                unused.push("--cwd");
            }
            if !unused.is_empty() {
                diag!(
                    "mcp-lurk: {} only apply with --mode watch or                      --mode enforce; running plain passthrough,                      nothing is recorded or blocked",
                    unused.join(", ")
                );
            }
            proxy::ProxyMode::Passthrough
        }
    };

    match proxy::run_proxy(&args.command, mode).await {
        Ok(code) => code,
        Err(error) => {
            diag!("mcp-lurk: {error:#}");
            1
        }
    }
}

fn review_command(args: ReviewArgs) -> i32 {
    let base = match base_dir_from(args.cwd.as_deref()) {
        Ok(base) => base,
        Err(error) => {
            diag!("mcp-lurk: {error:#}");
            return 1;
        }
    };
    let log_path = args
        .log
        .unwrap_or_else(|| PathBuf::from(".mcp-lurk/events.jsonl"));
    let policy_path = args
        .policy
        .unwrap_or_else(|| PathBuf::from(".mcp-lurk/policy.toml"));
    match review::run_review(
        &log_path,
        &policy_path,
        args.preset.as_deref(),
        args.server.as_deref(),
        &base,
    ) {
        Ok(code) => code,
        Err(error) => {
            diag!("mcp-lurk: {error:#}");
            1
        }
    }
}

/// Base directory relative paths resolve against (SPEC.md 4.5).
fn base_dir(args: &RunArgs) -> anyhow::Result<PathBuf> {
    base_dir_from(args.cwd.as_deref())
}

fn base_dir_from(cwd: Option<&std::path::Path>) -> anyhow::Result<PathBuf> {
    use anyhow::Context;
    match cwd {
        Some(cwd) => {
            let canonical = std::fs::canonicalize(cwd).with_context(|| {
                format!("--cwd {} is not an accessible directory", cwd.display())
            })?;
            if !canonical.is_dir() {
                anyhow::bail!("--cwd {} is not a directory", cwd.display());
            }
            Ok(canonical)
        }
        None => std::env::current_dir().context("failed to determine working directory"),
    }
}

/// Server name recorded in events.
fn server_name(args: &RunArgs) -> String {
    match &args.name {
        Some(name) => name.clone(),
        None => args
            .command
            .first()
            .map(|program| {
                std::path::Path::new(program)
                    .file_name()
                    .map(|name| strip_exe_suffix(&name.to_string_lossy()))
                    .unwrap_or_else(|| program.clone())
            })
            .unwrap_or_else(|| "unknown".to_string()),
    }
}

/// Open the event log (default `.mcp-lurk/events.jsonl`), failing
/// fast before the child spawns.
fn open_log(args: &RunArgs) -> anyhow::Result<event::EventLog> {
    let log_path = args
        .log
        .clone()
        .unwrap_or_else(|| PathBuf::from(".mcp-lurk/events.jsonl"));
    event::EventLog::open(&log_path)
}

/// Build watch-mode configuration, failing fast before the child
/// spawns: an unwritable event log or unreadable explicit policy
/// must never degrade into silently recording nothing. With an
/// explicit `--policy`, `would_deny` is evaluated against the full
/// policy; without one, against the built-in sensitive defaults.
fn build_watch_config(args: &RunArgs) -> anyhow::Result<proxy::WatchConfig> {
    let base_dir = base_dir(args)?;
    let (sensitive, policy) = match &args.policy {
        Some(policy_path) => {
            let policy = load_policy(policy_path, &base_dir)?;
            diag!(
                "mcp-lurk: watch mode: policy loaded from {};                  would_deny is evaluated against the full policy,                  nothing is blocked",
                policy_path.display()
            );
            (policy.sensitive().clone(), Some(policy))
        }
        None => (policy::SensitiveMatcher::with_defaults()?, None),
    };
    let log = open_log(args)?;
    diag!(
        "mcp-lurk: watch mode: recording tools/call events to {}          (nothing is blocked)",
        log.path().display()
    );
    Ok(proxy::WatchConfig {
        log,
        server: server_name(args),
        base_dir,
        sensitive,
        policy,
    })
}

/// Build enforce-mode configuration, failing fast before the child
/// spawns: a missing or invalid policy, or an unwritable event
/// log, must never degrade into unguarded proxying. The policy
/// defaults to `.mcp-lurk/policy.toml` (relative to the process
/// working directory, like `--log`).
fn build_enforce_config(args: &RunArgs) -> anyhow::Result<proxy::EnforceConfig> {
    let base_dir = base_dir(args)?;
    let policy_path = args
        .policy
        .clone()
        .unwrap_or_else(|| PathBuf::from(".mcp-lurk/policy.toml"));
    if !policy_path.exists() {
        anyhow::bail!(
            "policy file {} not found; run with --mode watch first,              then `mcp-lurk review` to create one, or pass --policy",
            policy_path.display()
        );
    }
    let policy = load_policy(&policy_path, &base_dir)?;
    if policy.default_allow {
        diag!(
            "mcp-lurk: WARNING: policy {} sets default_action = 'allow'; \
             unverifiable tools/call arguments will be allowed \
             (sensitive_deny and explicit deny rules still block). \
             This opts out of fail-closed enforcement.",
            policy_path.display()
        );
    }
    let server = server_name(args);
    if let Some(policy_server) = &policy.server
        && policy_server != &server
    {
        diag!(
            "mcp-lurk: note: policy {} was written for server              `{policy_server}`, this run records `{server}`",
            policy_path.display()
        );
    }
    let log = open_log(args)?;
    diag!(
        "mcp-lurk: enforce mode: policy {} loaded, recording          decisions to {}; denied tools/call are blocked",
        policy_path.display(),
        log.path().display()
    );
    Ok(proxy::EnforceConfig {
        log,
        server,
        base_dir,
        policy,
    })
}

fn load_policy(path: &std::path::Path, base: &std::path::Path) -> anyhow::Result<policy::Policy> {
    policy::Policy::load(path, base)
}

/// `mock_mcp_server.exe` on Windows is the same server as
/// `mock_mcp_server` elsewhere; record one name on every platform.
fn strip_exe_suffix(name: &str) -> String {
    match name.len().checked_sub(4) {
        Some(at)
            if at > 0
                && name
                    .get(at..)
                    .is_some_and(|suffix| suffix.eq_ignore_ascii_case(".exe")) =>
        {
            name[..at].to_string()
        }
        _ => name.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::strip_exe_suffix;

    #[test]
    fn exe_suffix_stripped_only_as_extension() {
        assert_eq!(strip_exe_suffix("mock_mcp_server.exe"), "mock_mcp_server");
        assert_eq!(strip_exe_suffix("Server.EXE"), "Server");
        assert_eq!(strip_exe_suffix("server.js"), "server.js");
        assert_eq!(strip_exe_suffix(".exe"), ".exe");
    }
}
