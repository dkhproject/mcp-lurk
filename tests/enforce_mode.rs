//! Stage 4 integration tests: policy engine + enforce mode.
//!
//! Seam under test is the public CLI plus the event log file:
//! `mcp-lurk run --mode enforce --policy <path> -- <mock server>`
//! must forward allowed `tools/call`s byte-for-byte, block denied
//! ones with a synthetic JSON-RPC error `-32001` (the mock must
//! never see them), fail closed on anything unverifiable, and log
//! allow and deny decisions with secrets redacted.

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

static COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!(
            "mcp-lurk-enforce-test-{}-{label}-{n}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create temp dir");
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

const POLICY: &str = r#"
version = 1
server = "filesystem"
default_action = "deny"
sensitive_deny = ["**/.env", "**/.env.*", "**/.ssh/**", "**/*.pem"]

[[rules]]
tool = "read_file"
action = "allow"
allow_paths = ["./src/**", "./README.md"]

[[rules]]
tool = "write_file"
action = "allow"
allow_paths = ["./src/**"]

[[rules]]
tool = "delete_file"
action = "deny"
reason = "Destructive file deletion disabled by policy"

[[rules]]
tool = "get_weather"
action = "allow"
"#;

/// Temp project with `src/`, a policy file, and a log path.
struct Project {
    dir: TempDir,
    policy: PathBuf,
    log: PathBuf,
}

impl Project {
    fn new(label: &str) -> Self {
        Self::with_policy(label, POLICY)
    }

    fn with_policy(label: &str, policy_text: &str) -> Self {
        let dir = TempDir::new(label);
        std::fs::create_dir_all(dir.path().join("src")).expect("src dir");
        let policy = dir.path().join("policy.toml");
        std::fs::write(&policy, policy_text).expect("write policy");
        let log = dir.path().join("events.jsonl");
        Self { dir, policy, log }
    }

    fn enforce_args(&self) -> Vec<String> {
        vec![
            "--mode".into(),
            "enforce".into(),
            "--policy".into(),
            self.policy.display().to_string(),
            "--log".into(),
            self.log.display().to_string(),
        ]
    }

    fn run(&self, input: &str) -> Output {
        run_proxy(self.dir.path(), &self.enforce_args(), input)
    }

    fn events(&self) -> Vec<serde_json::Value> {
        read_events(&self.log)
    }
}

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

fn tools_call(id: serde_json::Value, tool: &str, arguments: serde_json::Value) -> String {
    serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {"name": tool, "arguments": arguments},
    })
    .to_string()
}

fn stdout_lines(output: &Output) -> Vec<serde_json::Value> {
    let stdout = String::from_utf8(output.stdout.clone()).expect("stdout utf-8");
    stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str(l)
                .unwrap_or_else(|e| panic!("stdout line is not JSON {l:?}: {e}\nfull: {stdout}"))
        })
        .collect()
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr utf-8")
}

/// How many `tools/call` lines the mock actually received.
fn mock_tool_hits(output: &Output) -> usize {
    // Count the mock's "received" prefix only: proxy diagnostics
    // share stderr and can interleave mid-line, splitting
    // "received tools/call" across lines (seen in CI).
    stderr(output).matches("mock-mcp-server: received").count()
}

#[test]
fn enforce_allows_covered_path_and_blocks_sensitive_with_zero_mock_hits() {
    let project = Project::new("basic");
    let allowed = tools_call(
        1.into(),
        "read_file",
        serde_json::json!({"path": "src/main.rs"}),
    );
    let env = tools_call(2.into(), "read_file", serde_json::json!({"path": ".env"}));
    let traversal = tools_call(
        "req-3".into(),
        "read_file",
        serde_json::json!({"path": "src/../.env"}),
    );
    let outside = tools_call(
        4.into(),
        "read_file",
        serde_json::json!({"path": "docs/secret.txt"}),
    );
    let input = format!("{allowed}\n{env}\n{traversal}\n{outside}\n");
    let output = project.run(&input);
    assert!(output.status.success(), "stderr: {}", stderr(&output));

    let lines = stdout_lines(&output);
    assert_eq!(lines.len(), 4, "one response per request: {lines:?}");
    // Responses arrive intact and in request order.
    assert_eq!(lines[0]["id"], 1);
    assert!(lines[0]["result"]["echo_raw"].is_string(), "{lines:?}");
    for (line, id) in lines[1..]
        .iter()
        .zip([serde_json::json!(2), "req-3".into(), 4.into()])
    {
        assert_eq!(line["id"], id, "id preserved: {line}");
        assert_eq!(line["error"]["code"], -32001, "{line}");
        assert_eq!(line["jsonrpc"], "2.0");
    }
    assert!(
        lines[1]["error"]["message"]
            .as_str()
            .expect("message")
            .contains(".env"),
        "deny message names the path/rule: {lines:?}"
    );
    assert_eq!(
        mock_tool_hits(&output),
        1,
        "only the allowed call may reach the mock: {}",
        stderr(&output)
    );

    let events = project.events();
    assert_eq!(events.len(), 4, "{events:?}");
    assert_eq!(events[0]["decision"], "allow");
    assert_eq!(events[0]["would_deny"], false);
    for event in &events[1..] {
        assert_eq!(event["decision"], "deny", "{event}");
        assert_eq!(event["would_deny"], true, "{event}");
        assert_eq!(event["would_deny_reason"], event["reason"], "{event}");
    }
    assert_eq!(events[1]["sensitive"], true);
    assert!(
        events[1]["reason"]
            .as_str()
            .expect("reason")
            .starts_with("sensitive_deny:"),
        "{events:?}"
    );
}

#[cfg(unix)]
#[test]
fn enforce_blocks_symlink_to_sensitive_file() {
    let project = Project::new("symlink");
    std::fs::write(project.dir.path().join(".env"), "SECRET=1").expect("env");
    std::os::unix::fs::symlink(
        project.dir.path().join(".env"),
        project.dir.path().join("src/innocent.txt"),
    )
    .expect("symlink");
    let call = tools_call(
        1.into(),
        "read_file",
        serde_json::json!({"path": "src/innocent.txt"}),
    );
    let output = project.run(&format!("{call}\n"));
    let lines = stdout_lines(&output);
    assert_eq!(lines[0]["error"]["code"], -32001, "{lines:?}");
    assert_eq!(mock_tool_hits(&output), 0);
}

#[test]
fn enforce_fails_closed_on_unverifiable_calls() {
    let project = Project::new("failclosed");
    let cases = [
        // No recognized path, tool has path rules.
        tools_call(1.into(), "read_file", serde_json::json!({"text": "hi"})),
        // Path hidden under an unrecognized argument name.
        tools_call(
            2.into(),
            "read_file",
            serde_json::json!({"path": "src/main.rs", "target": "/etc/passwd"}),
        ),
        // One allowed path plus one uncovered path.
        tools_call(
            3.into(),
            "read_file",
            serde_json::json!({"paths": ["src/main.rs", "docs/x.txt"]}),
        ),
        // Malformed path argument shape.
        tools_call(4.into(), "read_file", serde_json::json!({"path": 42})),
        // Unknown tool, no rule at all.
        tools_call(5.into(), "unknown_tool", serde_json::json!({"path": "src/main.rs"})),
        // Path hiding in an array under an unrecognized name.
        tools_call(
            7.into(),
            "read_file",
            serde_json::json!({"path": "src/main.rs", "targets": ["/etc/passwd"]}),
        ),
        // Uppercase FILE scheme reaching for .env via a tool-only rule.
        tools_call(
            8.into(),
            "get_weather",
            serde_json::json!({"uri": "FILE:///etc/.env"}),
        ),
        // Missing tool name.
        serde_json::json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"arguments":{"path":"src/main.rs"}}})
            .to_string(),
    ];
    let input = cases.join("\n") + "\n";
    let output = project.run(&input);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let lines = stdout_lines(&output);
    assert_eq!(lines.len(), cases.len(), "{lines:?}");
    for line in &lines {
        assert_eq!(line["error"]["code"], -32001, "{line}");
    }
    assert_eq!(mock_tool_hits(&output), 0, "{}", stderr(&output));
    let events = project.events();
    assert_eq!(events.len(), cases.len());
    assert!(events.iter().all(|e| e["decision"] == "deny"), "{events:?}");
}

#[test]
fn enforce_explicit_deny_and_tool_only_allow_rules() {
    let project = Project::new("rules");
    let delete = tools_call(
        1.into(),
        "delete_file",
        serde_json::json!({"path": "src/main.rs"}),
    );
    let weather = tools_call(
        2.into(),
        "get_weather",
        serde_json::json!({"city": "Jakarta"}),
    );
    // Tool-only allow must not reach a sensitive path.
    let weather_env = tools_call(3.into(), "get_weather", serde_json::json!({"path": ".env"}));
    let output = project.run(&format!("{delete}\n{weather}\n{weather_env}\n"));
    let lines = stdout_lines(&output);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0]["error"]["code"], -32001, "{lines:?}");
    assert!(
        lines[0]["error"]["message"]
            .as_str()
            .expect("message")
            .contains("Destructive"),
        "explicit deny reason is surfaced: {lines:?}"
    );
    assert!(lines[1]["result"].is_object(), "weather allowed: {lines:?}");
    assert_eq!(lines[2]["error"]["code"], -32001, "{lines:?}");
    assert_eq!(mock_tool_hits(&output), 1);
}

#[test]
fn enforce_default_action_allow_opts_out_but_sensitive_still_blocks() {
    let project = Project::with_policy(
        "defaultallow",
        "version = 1\ndefault_action = \"allow\"\n\
         sensitive_deny = [\"**/.env\"]\n",
    );
    let unknown = tools_call(1.into(), "anything", serde_json::json!({"text": "hi"}));
    let env = tools_call(2.into(), "read_file", serde_json::json!({"path": ".env"}));
    let output = project.run(&format!("{unknown}\n{env}\n"));
    let lines = stdout_lines(&output);
    assert!(lines[0]["result"].is_object(), "{lines:?}");
    assert_eq!(lines[1]["error"]["code"], -32001, "{lines:?}");
    assert!(
        stderr(&output).contains("default_action"),
        "default allow must warn at startup: {}",
        stderr(&output)
    );
}

#[test]
fn enforce_missing_or_invalid_policy_fails_fast_before_child() {
    let dir = TempDir::new("badpolicy");
    let log = dir.path().join("events.jsonl");
    let cases: Vec<(String, Option<&str>)> = vec![
        ("missing".into(), None),
        ("broken".into(), Some("version = [\n")),
        (
            "empty-allow".into(),
            Some(
                "version = 1\n[[rules]]\ntool = \"read_file\"\naction = \"allow\"\nallow_paths = []\n",
            ),
        ),
        (
            "bad-glob".into(),
            Some(
                "version = 1\n[[rules]]\ntool = \"read_file\"\naction = \"allow\"\nallow_paths = [\"[unclosed\"]\n",
            ),
        ),
        (
            "bad-action".into(),
            Some("version = 1\ndefault_action = \"maybe\"\n"),
        ),
        (
            "unknown-field".into(),
            Some("version = 1\ndefualt_action = \"deny\"\n"),
        ),
    ];
    for (label, text) in cases {
        let policy = dir.path().join(format!("{label}.toml"));
        if let Some(text) = text {
            std::fs::write(&policy, text).expect("write policy");
        }
        let args = vec![
            "--mode".into(),
            "enforce".into(),
            "--policy".into(),
            policy.display().to_string(),
            "--log".into(),
            log.display().to_string(),
        ];
        let output = run_proxy(dir.path(), &args, "");
        assert!(!output.status.success(), "{label} must fail");
        assert!(output.stdout.is_empty(), "{label}: stdout must stay clean");
        let err = stderr(&output);
        assert!(
            !err.contains("mock-mcp-server: ready"),
            "{label}: child must not spawn: {err}"
        );
        assert!(err.contains("policy"), "{label}: {err}");
    }
}

#[test]
fn enforce_default_policy_path_is_used_without_flag() {
    let dir = TempDir::new("defaultpolicy");
    std::fs::create_dir_all(dir.path().join("src")).expect("src");
    std::fs::create_dir_all(dir.path().join(".mcp-lurk")).expect("policy dir");
    std::fs::write(dir.path().join(".mcp-lurk/policy.toml"), POLICY).expect("policy");
    let args = vec!["--mode".into(), "enforce".into()];
    let call = tools_call(1.into(), "read_file", serde_json::json!({"path": ".env"}));
    let output = run_proxy(dir.path(), &args, &format!("{call}\n"));
    let lines = stdout_lines(&output);
    assert_eq!(lines[0]["error"]["code"], -32001, "{lines:?}");
    // Default log path too.
    let events = read_events(&dir.path().join(".mcp-lurk/events.jsonl"));
    assert_eq!(events[0]["decision"], "deny");
}

#[test]
fn enforce_malformed_batch_and_duplicate_keys_fail_closed() {
    let project = Project::new("malformed");
    let allowed = tools_call(
        1.into(),
        "read_file",
        serde_json::json!({"path": "src/main.rs"}),
    );
    let batch = format!("[{allowed}]");
    // Duplicate "method" key: first says tools/call, second ping —
    // parser-differential bait; must not be forwarded.
    let duplicate = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"method\":\"ping\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\".env\"}}}";
    let input = format!("not json at all\n{batch}\n{duplicate}\n{allowed}\n");
    let output = project.run(&input);
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let stdout = String::from_utf8(output.stdout.clone()).expect("stdout utf-8");
    assert!(
        !stdout.contains("not json at all"),
        "malformed line must not be forwarded/echoed: {stdout}"
    );
    let lines = stdout_lines(&output);
    assert_eq!(
        lines.len(),
        1,
        "only the valid allowed call answers: {lines:?}"
    );
    assert_eq!(lines[0]["id"], 1);
    assert_eq!(mock_tool_hits(&output), 1, "{}", stderr(&output));
    assert!(
        !stderr(&output).contains("malformed line echoed"),
        "mock never saw malformed bytes: {}",
        stderr(&output)
    );
}

#[test]
fn enforce_notification_deny_is_dropped_and_null_id_answered() {
    let project = Project::new("notification");
    let notification = serde_json::json!({
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": ".env"}},
    })
    .to_string();
    let null_id = tools_call(
        serde_json::Value::Null,
        "read_file",
        serde_json::json!({"path": ".env"}),
    );
    let allowed = tools_call(
        9.into(),
        "read_file",
        serde_json::json!({"path": "src/main.rs"}),
    );
    let output = project.run(&format!("{notification}\n{null_id}\n{allowed}\n"));
    let lines = stdout_lines(&output);
    assert_eq!(lines.len(), 2, "notification gets no response: {lines:?}");
    assert_eq!(lines[0]["id"], serde_json::Value::Null);
    assert_eq!(lines[0]["error"]["code"], -32001);
    assert_eq!(lines[1]["id"], 9);
    assert_eq!(mock_tool_hits(&output), 1);
    let events = project.events();
    assert_eq!(events.len(), 3, "notification deny is logged: {events:?}");
    assert_eq!(events[0]["decision"], "deny");
}

#[test]
fn enforce_crlf_and_final_line_without_newline() {
    let project = Project::new("crlf");
    let allowed = tools_call(
        1.into(),
        "read_file",
        serde_json::json!({"path": "src/main.rs"}),
    );
    let denied = tools_call(2.into(), "read_file", serde_json::json!({"path": ".env"}));
    // CRLF line endings, and the denied final line has no newline.
    let input = format!("{allowed}\r\n{denied}");
    let output = project.run(&input);
    let lines = stdout_lines(&output);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0]["result"].is_object(), "{lines:?}");
    assert_eq!(lines[1]["error"]["code"], -32001, "{lines:?}");
    assert_eq!(mock_tool_hits(&output), 1);
}

#[test]
fn enforce_oversized_line_is_dropped_not_forwarded() {
    let project = Project::new("oversized");
    let big = tools_call(
        1.into(),
        "write_file",
        serde_json::json!({"path": "src/big.rs", "content": "x".repeat(17 * 1024 * 1024)}),
    );
    let allowed = tools_call(
        2.into(),
        "read_file",
        serde_json::json!({"path": "src/main.rs"}),
    );
    let output = project.run(&format!("{big}\n{allowed}\n"));
    assert!(
        output.status.success(),
        "stderr tail: {}",
        &stderr(&output)[..200.min(stderr(&output).len())]
    );
    let lines = stdout_lines(&output);
    assert_eq!(
        lines.len(),
        1,
        "oversized line gets no answer: {} lines",
        lines.len()
    );
    assert_eq!(lines[0]["id"], 2);
    assert_eq!(mock_tool_hits(&output), 1);
}

#[test]
fn enforce_event_log_redacts_secrets() {
    let project = Project::new("redact");
    let call = tools_call(
        1.into(),
        "write_file",
        serde_json::json!({"path": "src/lib.rs", "content": "API_KEY=sk-test123"}),
    );
    let denied = tools_call(
        2.into(),
        "read_file",
        serde_json::json!({"path": ".env", "api_key": "sk-test123"}),
    );
    let output = project.run(&format!("{call}\n{denied}\n"));
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let raw = std::fs::read_to_string(&project.log).expect("log");
    assert!(!raw.contains("sk-test123"), "secret leaked into log: {raw}");
    let events = project.events();
    assert_eq!(events[0]["decision"], "allow");
    assert_eq!(events[0]["redacted"], true);
    assert_eq!(events[1]["decision"], "deny");
    assert_eq!(events[1]["redacted"], true);
    // The synthetic deny must not echo the secret either. (The
    // allowed call's mock echo legitimately contains its content;
    // that is the child server's own output, not mcp-lurk's.)
    let lines = stdout_lines(&output);
    let deny_line = lines
        .iter()
        .find(|l| l["error"]["code"] == -32001)
        .expect("deny response");
    assert!(
        !deny_line.to_string().contains("sk-test123"),
        "secret in synthetic deny: {deny_line}"
    );
}

#[test]
fn watch_with_policy_evaluates_full_rules_for_would_deny() {
    let project = Project::new("watchpolicy");
    let args = vec![
        "--mode".into(),
        "watch".into(),
        "--policy".into(),
        project.policy.display().to_string(),
        "--log".into(),
        project.log.display().to_string(),
    ];
    let outside = tools_call(
        1.into(),
        "read_file",
        serde_json::json!({"path": "docs/x.txt"}),
    );
    let inside = tools_call(
        2.into(),
        "read_file",
        serde_json::json!({"path": "src/main.rs"}),
    );
    let output = run_proxy(project.dir.path(), &args, &format!("{outside}\n{inside}\n"));
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    assert!(
        !stderr(&output).contains("not evaluated yet"),
        "rules are evaluated now: {}",
        stderr(&output)
    );
    // Watch blocks nothing: both reach the mock.
    assert_eq!(mock_tool_hits(&output), 2);
    let events = project.events();
    assert_eq!(events[0]["decision"], "allow");
    assert_eq!(
        events[0]["would_deny"], true,
        "uncovered path would be denied by the rules: {events:?}"
    );
    assert_eq!(events[1]["would_deny"], false);
}

#[test]
fn enforce_shipped_preset_evaluates_as_documented() {
    let dir = TempDir::new("preset");
    std::fs::create_dir_all(dir.path().join("src")).expect("src");
    let preset = PathBuf::from(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/presets/filesystem-basic.toml"
    ));
    let log = dir.path().join("events.jsonl");
    let args = vec![
        "--mode".into(),
        "enforce".into(),
        "--policy".into(),
        preset.display().to_string(),
        "--log".into(),
        log.display().to_string(),
    ];
    let read_src = tools_call(
        1.into(),
        "read_file",
        serde_json::json!({"path": "src/main.rs"}),
    );
    let write_docs = tools_call(
        2.into(),
        "write_file",
        serde_json::json!({"path": "docs/x.md", "content": "hi"}),
    );
    let read_env = tools_call(3.into(), "read_file", serde_json::json!({"path": ".env"}));
    let output = run_proxy(
        dir.path(),
        &args,
        &format!("{read_src}\n{write_docs}\n{read_env}\n"),
    );
    let lines = stdout_lines(&output);
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert!(lines[0]["result"].is_object(), "{lines:?}");
    assert_eq!(lines[1]["error"]["code"], -32001, "{lines:?}");
    assert_eq!(lines[2]["error"]["code"], -32001, "{lines:?}");
    assert_eq!(mock_tool_hits(&output), 1);
}
