//! Stage 3 integration tests: watch mode + `events.jsonl`.
//!
//! Seam under test is the public CLI plus the event log file:
//! `mcp-lurk run --mode watch --log <path> -- <mock server>` must
//! record one JSONL event per `tools/call` (metadata only, secrets
//! redacted, `decision` always `allow`, sensitive access flagged via
//! `would_deny`) while forwarding every byte unchanged and blocking
//! nothing. Enforce behaviour lives in `tests/enforce_mode.rs`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

fn mock_path() -> PathBuf {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_mcp-lurk"));
    let dir = bin.parent().expect("binary has a parent dir");
    let name = if cfg!(windows) {
        "mock_mcp_server.exe"
    } else {
        "mock_mcp_server"
    };
    let path = dir.join("examples").join(name);
    assert!(
        path.exists(),
        "mock example binary missing at {} (run full `cargo test`, or \
         `cargo build --examples` first when filtering to one test file)",
        path.display()
    );
    path
}

/// Path in the normalized form events record: `/` separators and
/// no Windows verbatim (`\\?\`) prefix from canonicalize().
fn normalized_display(path: &Path) -> String {
    let slashed = path.display().to_string().replace('\\', "/");
    if let Some(rest) = slashed.strip_prefix("//?/UNC/") {
        format!("//{rest}")
    } else if let Some(rest) = slashed.strip_prefix("//?/") {
        rest.to_string()
    } else {
        slashed
    }
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);

/// Unique temp directory per test, removed on drop.
struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "mcp-lurk-watch-test-{}-{label}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
        // Canonicalize so expected normalized paths match even where
        // the temp dir itself sits behind a symlink.
        let path = std::fs::canonicalize(&path).expect("canonicalize temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Run the proxy (in `cwd`) with the mock as child, feed `input`,
/// close stdin, collect output.
fn run_proxy(cwd: &Path, extra_proxy_args: &[String], input: &str) -> Output {
    let mock = mock_path();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-lurk"));
    cmd.arg("run")
        .args(extra_proxy_args)
        .arg("--")
        .arg(&mock)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn mcp-lurk");
    use std::io::Write;
    child
        .stdin
        .as_mut()
        .expect("stdin piped")
        .write_all(input.as_bytes())
        .expect("write proxy stdin");
    child.wait_with_output().expect("wait for mcp-lurk")
}

fn watch_args(log: &Path) -> Vec<String> {
    vec![
        "--mode".into(),
        "watch".into(),
        "--log".into(),
        log.display().to_string(),
    ]
}

fn read_events(log: &Path) -> Vec<serde_json::Value> {
    let text = std::fs::read_to_string(log)
        .unwrap_or_else(|e| panic!("event log {} unreadable: {e}", log.display()));
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str(l).unwrap_or_else(|e| panic!("invalid JSONL line {l:?}: {e}"))
        })
        .collect()
}

fn tools_call(id: u32, tool: &str, arguments: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    })
    .to_string()
}

#[test]
fn watch_records_tools_call_only_with_normalized_paths() {
    let dir = TempDir::new("records");
    std::fs::create_dir_all(dir.path().join("src")).expect("src dir");
    let log = dir.path().join("events.jsonl");
    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let tools_list = r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#;
    let call = tools_call(3, "read_file", serde_json::json!({"path": "src/main.rs"}));
    let input = format!("{initialize}\n{tools_list}\n{call}\n");

    let output = run_proxy(dir.path(), &watch_args(&log), &input);

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout utf-8");
    assert!(stdout.contains("\"id\":3"), "response received: {stdout}");
    let stderr = String::from_utf8(output.stderr).expect("stderr utf-8");
    assert!(
        !stderr.contains("nothing is recorded"),
        "watch now records; old warning must be gone: {stderr}"
    );

    let events = read_events(&log);
    assert_eq!(events.len(), 1, "only tools/call is logged: {events:?}");
    let event = &events[0];
    assert_eq!(event["server"], "mock_mcp_server");
    assert_eq!(event["tool"], "read_file");
    let expected_path = normalized_display(&dir.path().join("src/main.rs"));
    assert_eq!(event["paths"], serde_json::json!([expected_path]));
    assert_eq!(event["path_args"], serde_json::json!(["path"]));
    assert_eq!(event["arg_keys"], serde_json::json!(["path"]));
    assert_eq!(event["redacted"], false);
    assert_eq!(event["sensitive"], false);
    assert_eq!(event["decision"], "allow");
    assert_eq!(event["would_deny"], false);
    assert_eq!(event["reason"], "watch_mode");
    assert_eq!(event["would_deny_reason"], serde_json::Value::Null);
    let ts = event["ts"].as_str().expect("ts string");
    assert!(
        ts.len() == 20 && ts.ends_with('Z') && ts.as_bytes()[10] == b'T',
        "ts must be ISO-8601 UTC: {ts}"
    );
}

#[test]
fn watch_flags_sensitive_paths_but_blocks_nothing() {
    let dir = TempDir::new("sensitive");
    std::fs::create_dir_all(dir.path().join("src")).expect("src dir");
    let log = dir.path().join("events.jsonl");
    let direct = tools_call(1, "read_file", serde_json::json!({"path": ".env"}));
    let traversal = tools_call(2, "read_file", serde_json::json!({"path": "src/../.env"}));
    let upper = tools_call(3, "read_file", serde_json::json!({"path": ".ENV"}));
    let input = format!("{direct}\n{traversal}\n{upper}\n");

    let output = run_proxy(dir.path(), &watch_args(&log), &input);

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout utf-8");
    for id in [1, 2, 3] {
        assert!(
            stdout.contains(&format!("\"id\":{id}")),
            "watch must forward call {id} to the mock: {stdout}"
        );
    }
    let events = read_events(&log);
    assert_eq!(events.len(), 3);
    for event in &events {
        assert_eq!(event["decision"], "allow", "watch blocks nothing");
        assert_eq!(event["would_deny"], true, "{event}");
        assert_eq!(event["sensitive"], true, "{event}");
        let reason = event["would_deny_reason"].as_str().expect("reason");
        assert!(reason.starts_with("sensitive_deny:"), "{reason}");
    }
    // Traversal collapses to the same normalized path as the direct hit.
    assert_eq!(events[0]["paths"], events[1]["paths"]);
}

#[test]
fn watch_redacts_secrets_and_payloads() {
    let dir = TempDir::new("redact");
    let log = dir.path().join("events.jsonl");
    let call = tools_call(
        1,
        "write_file",
        serde_json::json!({
            "path": "src/lib.rs",
            "api_key": "sk-test123",
            "content": "API_KEY=sk-test123 and a long body that must not be logged verbatim",
            "password": "hunter2",
        }),
    );
    let output = run_proxy(dir.path(), &watch_args(&log), &format!("{call}\n"));
    assert!(output.status.success());

    let raw = std::fs::read_to_string(&log).expect("log exists");
    assert!(!raw.contains("sk-test123"), "secret leaked into log: {raw}");
    assert!(!raw.contains("hunter2"), "password leaked into log: {raw}");
    assert!(!raw.contains("long body"), "payload leaked into log: {raw}");
    let events = read_events(&log);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["redacted"], true);
    let keys = events[0]["arg_keys"].as_array().expect("arg_keys array");
    for key in ["api_key", "content", "password", "path"] {
        assert!(
            keys.iter().any(|k| k == key),
            "arg_keys must name {key}: {keys:?}"
        );
    }
}

#[test]
fn watch_forwards_malformed_unlogged_and_keeps_working() {
    let dir = TempDir::new("malformed");
    let log = dir.path().join("events.jsonl");
    let malformed = "this is {not json at all";
    let call = tools_call(1, "read_file", serde_json::json!({"path": "README.md"}));
    let input = format!("{malformed}\n{call}\n");

    let output = run_proxy(dir.path(), &watch_args(&log), &input);

    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout utf-8");
    assert_eq!(
        stdout.lines().next(),
        Some(malformed),
        "malformed bytes round-trip verbatim: {stdout}"
    );
    assert!(stdout.contains("\"id\":1"), "{stdout}");
    let events = read_events(&log);
    assert_eq!(events.len(), 1, "malformed line is not an event");
    assert_eq!(events[0]["tool"], "read_file");
}

#[test]
fn watch_appends_creates_parent_dirs_and_uses_private_permissions() {
    let dir = TempDir::new("append");
    let log = dir.path().join("nested/deeper/events.jsonl");
    std::fs::create_dir_all(log.parent().expect("parent")).expect("parent dir");
    std::fs::write(&log, "{\"old\":true}\n").expect("prefill log");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644))
            .expect("loosen log permissions");
    }
    let call = tools_call(1, "read_file", serde_json::json!({"path": "a.txt"}));
    let output = run_proxy(dir.path(), &watch_args(&log), &format!("{call}\n"));
    assert!(output.status.success());
    let raw = std::fs::read_to_string(&log).expect("log exists");
    assert_eq!(raw.lines().count(), 2, "append, never truncate: {raw}");
    assert!(raw.starts_with("{\"old\":true}"), "{raw}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&log)
            .expect("log metadata")
            .permissions()
            .mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "pre-existing event log must be tightened to private"
        );
    }

    // Fresh log in a not-yet-existing directory tree.
    let fresh = dir.path().join("brand/new/events.jsonl");
    let output = run_proxy(dir.path(), &watch_args(&fresh), &format!("{call}\n"));
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(read_events(&fresh).len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&fresh)
            .expect("log metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "event log must be private");
    }
}

#[test]
fn watch_name_and_cwd_flags_shape_events() {
    let dir = TempDir::new("name-cwd");
    let project = dir.path().join("project");
    std::fs::create_dir_all(project.join("src")).expect("project src");
    let log = dir.path().join("events.jsonl");
    let mut args = watch_args(&log);
    args.extend([
        "--name".into(),
        "filesystem".into(),
        "--cwd".into(),
        project.display().to_string(),
    ]);
    let call = tools_call(1, "read_file", serde_json::json!({"path": "src/main.rs"}));
    // Proxy process runs in dir/, but --cwd is the base directory.
    let output = run_proxy(dir.path(), &args, &format!("{call}\n"));
    assert!(output.status.success());
    let events = read_events(&log);
    assert_eq!(events[0]["server"], "filesystem");
    let expected = normalized_display(&project.join("src/main.rs"));
    assert_eq!(events[0]["paths"], serde_json::json!([expected]));
}

#[test]
fn no_mode_is_passthrough_without_any_log() {
    let dir = TempDir::new("nomode");
    let call = tools_call(1, "read_file", serde_json::json!({"path": ".env"}));
    let output = run_proxy(dir.path(), &[], &format!("{call}\n"));
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout utf-8");
    assert!(stdout.contains("\"id\":1"), "{stdout}");
    assert!(
        !dir.path().join(".mcp-lurk").exists(),
        "plain passthrough must not create a log"
    );
}

#[test]
fn watch_default_log_path_is_created_under_cwd() {
    let dir = TempDir::new("defaultlog");
    let call = tools_call(1, "read_file", serde_json::json!({"path": "a.txt"}));
    let output = run_proxy(
        dir.path(),
        &["--mode".into(), "watch".into()],
        &format!("{call}\n"),
    );
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let events = read_events(&dir.path().join(".mcp-lurk/events.jsonl"));
    assert_eq!(events.len(), 1);
}

#[test]
fn watch_fails_fast_when_log_cannot_be_opened() {
    let dir = TempDir::new("badlog");
    // --log pointing at an existing directory cannot be opened.
    let output = run_proxy(dir.path(), &watch_args(dir.path()), "");
    assert!(!output.status.success(), "must fail fast, not fake-watch");
    assert!(output.stdout.is_empty(), "stdout stays clean");
    let stderr = String::from_utf8(output.stderr).expect("stderr utf-8");
    assert!(
        stderr.contains("event log"),
        "error must name the event log: {stderr}"
    );
    assert!(
        !stderr.contains("mock-mcp-server: ready"),
        "child must not spawn when the log cannot open: {stderr}"
    );
}

#[test]
fn watch_extracts_nested_arrays_and_file_uris_and_flags_bad_shapes() {
    let dir = TempDir::new("extract");
    let log = dir.path().join("events.jsonl");
    let nested = tools_call(
        1,
        "edit_files",
        serde_json::json!({"edits": [{"filePath": "src/a.rs"}, {"path": "src/b.rs"}]}),
    );
    let array = tools_call(
        2,
        "read_files",
        serde_json::json!({"paths": ["docs/x.md", "docs/y.md"]}),
    );
    let uri_path = dir.path().join("src/uri.rs");
    let uri = tools_call(
        3,
        "read_file",
        serde_json::json!({"uri": format!("file:///{}", normalized_display(&uri_path).trim_start_matches('/'))}),
    );
    let malformed = tools_call(4, "read_file", serde_json::json!({"path": 42}));
    let hidden = tools_call(
        5,
        "read_file",
        serde_json::json!({"path": "src/a.rs", "target": "/etc/passwd"}),
    );
    let input = format!("{nested}\n{array}\n{uri}\n{malformed}\n{hidden}\n");

    let output = run_proxy(dir.path(), &watch_args(&log), &input);
    assert!(output.status.success());
    let events = read_events(&log);
    assert_eq!(events.len(), 5, "{events:?}");

    let paths = |e: &serde_json::Value| {
        e["paths"]
            .as_array()
            .expect("paths array")
            .iter()
            .map(|p| p.as_str().expect("path string").to_string())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        paths(&events[0]),
        vec![
            normalized_display(&dir.path().join("src/a.rs")),
            normalized_display(&dir.path().join("src/b.rs")),
        ]
    );
    assert_eq!(paths(&events[1]).len(), 2);
    assert_eq!(paths(&events[2]), vec![normalized_display(&uri_path)]);
    assert_eq!(events[3]["would_deny"], true);
    assert!(
        events[3]["would_deny_reason"]
            .as_str()
            .expect("reason")
            .starts_with("malformed_path_argument:"),
        "{}",
        events[3]
    );
    assert_eq!(events[4]["would_deny"], true);
    assert!(
        events[4]["would_deny_reason"]
            .as_str()
            .expect("reason")
            .starts_with("unrecognized_path_argument:"),
        "{}",
        events[4]
    );
    for event in &events {
        assert_eq!(event["decision"], "allow");
    }
}

#[test]
fn watch_uses_policy_sensitive_deny_when_policy_given() {
    let dir = TempDir::new("policy");
    let log = dir.path().join("events.jsonl");
    let policy = dir.path().join("policy.toml");
    std::fs::write(
        &policy,
        "version = 1\nserver = \"filesystem\"\ndefault_action = \"deny\"\n\
         sensitive_deny = [\"**/*.secret\"]\n",
    )
    .expect("write policy");
    let mut args = watch_args(&log);
    args.extend(["--policy".into(), policy.display().to_string()]);
    let call = tools_call(1, "read_file", serde_json::json!({"path": "keys.secret"}));
    let output = run_proxy(dir.path(), &args, &format!("{call}\n"));
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr utf-8");
    assert!(
        stderr.contains("full policy"),
        "watch with a policy evaluates would_deny against it: {stderr}"
    );
    let events = read_events(&log);
    assert_eq!(events[0]["sensitive"], true);
    assert_eq!(events[0]["would_deny"], true);
}

#[test]
fn watch_missing_explicit_policy_fails_fast() {
    let dir = TempDir::new("badpolicy");
    let log = dir.path().join("events.jsonl");
    let mut args = watch_args(&log);
    args.extend([
        "--policy".into(),
        dir.path().join("nope.toml").display().to_string(),
    ]);
    let output = run_proxy(dir.path(), &args, "");
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).expect("stderr utf-8");
    assert!(stderr.contains("policy"), "{stderr}");
    assert!(!stderr.contains("mock-mcp-server: ready"), "{stderr}");
}

#[test]
fn watch_logs_final_line_without_newline_and_long_lines() {
    let dir = TempDir::new("nonewline");
    let log = dir.path().join("events.jsonl");
    let long_content = "x".repeat(200_000);
    let long_call = tools_call(
        1,
        "write_file",
        serde_json::json!({"path": "src/big.rs", "content": long_content}),
    );
    let last_call = tools_call(2, "read_file", serde_json::json!({"path": "a.txt"}));
    // No trailing newline on the final line.
    let input = format!("{long_call}\n{last_call}");

    let output = run_proxy(dir.path(), &watch_args(&log), &input);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout utf-8");
    assert!(stdout.contains("\"id\":1"), "long line forwarded");
    assert!(stdout.contains("\"id\":2"), "final line forwarded");
    let events = read_events(&log);
    assert_eq!(events.len(), 2, "{events:?}");
    assert_eq!(events[0]["redacted"], true);
    let raw = std::fs::read_to_string(&log).expect("log");
    assert!(
        !raw.contains(&"x".repeat(1000)),
        "payload must not be logged"
    );
}
