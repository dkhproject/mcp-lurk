//! Stage 5 integration tests: interactive review.
//!
//! Seam under test is the public CLI: `mcp-lurk review` reading an
//! `events.jsonl`, accepting simulated `[y/N]` answers on stdin,
//! writing `policy.toml`, and that policy immediately working
//! under `--mode enforce` against the mock MCP server.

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
            "mcp-lurk-review-test-{}-{label}-{n}",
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

struct Project {
    dir: TempDir,
    log: PathBuf,
    policy: PathBuf,
}

impl Project {
    fn new(label: &str) -> Self {
        let dir = TempDir::new(label);
        std::fs::create_dir_all(dir.path().join("src/auth")).expect("src/auth");
        std::fs::create_dir_all(dir.path().join("src/public")).expect("src/public");
        std::fs::write(dir.path().join("src/main.rs"), "fn main() {}").expect("main.rs");
        std::fs::write(dir.path().join("src/lib.rs"), "").expect("lib.rs");
        std::fs::write(dir.path().join("Cargo.toml"), "[package]").expect("Cargo.toml");
        let log = dir.path().join("events.jsonl");
        let policy = dir.path().join("policy.toml");
        Self { dir, log, policy }
    }

    fn base(&self) -> String {
        // Normalized form events record: `/` separators, no Windows
        // verbatim prefix from canonicalize().
        let slashed = self.dir.path().display().to_string().replace('\\', "/");
        slashed
            .strip_prefix("//?/")
            .map(str::to_string)
            .unwrap_or(slashed)
    }

    fn write_log(&self, lines: &[String]) {
        std::fs::write(&self.log, lines.join("\n") + "\n").expect("write log");
    }

    fn review(&self, answers: &str) -> Output {
        self.review_extra(answers, &[])
    }

    fn review_extra(&self, answers: &str, extra: &[&str]) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-lurk"));
        cmd.arg("review")
            .arg("--log")
            .arg(&self.log)
            .arg("--policy")
            .arg(&self.policy)
            .args(extra)
            .current_dir(self.dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        run_with_stdin(cmd, answers)
    }

    fn enforce(&self, input: &str) -> Output {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-lurk"));
        cmd.arg("run")
            .args(["--mode", "enforce", "--policy"])
            .arg(&self.policy)
            .arg("--log")
            .arg(self.dir.path().join("enforce-events.jsonl"))
            .arg("--")
            .arg(mock_path())
            .current_dir(self.dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        run_with_stdin(cmd, input)
    }

    fn policy_text(&self) -> String {
        std::fs::read_to_string(&self.policy).expect("policy written")
    }
}

fn run_with_stdin(mut cmd: Command, input: &str) -> Output {
    let mut child = cmd.spawn().expect("spawn mcp-lurk");
    use std::io::Write;
    child
        .stdin
        .as_mut()
        .expect("stdin piped")
        .write_all(input.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait for mcp-lurk")
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("stdout is utf-8")
}

fn stderr(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("stderr is utf-8")
}

/// One events.jsonl line in the exact SPEC 4.4 shape.
fn event(
    server: &str,
    tool: &str,
    paths: &[&str],
    sensitive: bool,
    decision: &str,
    would_deny_reason: Option<&str>,
) -> String {
    serde_json::json!({
        "ts": "2026-12-20T09:14:02Z",
        "server": server,
        "tool": tool,
        "paths": paths,
        "arg_keys": ["path"],
        "path_args": if paths.is_empty() { Vec::<&str>::new() } else { vec!["path"] },
        "redacted": false,
        "sensitive": sensitive,
        "decision": decision,
        "would_deny": would_deny_reason.is_some(),
        "reason": if decision == "deny" {
            would_deny_reason.unwrap_or("default_deny")
        } else {
            "watch_mode"
        },
        "would_deny_reason": would_deny_reason,
    })
    .to_string()
}

#[test]
fn review_writes_policy_that_enforce_immediately_uses() {
    let project = Project::new("e2e");
    let base = project.base();
    project.write_log(&[
        event(
            "filesystem",
            "read_file",
            &[&format!("{base}/src/main.rs")],
            false,
            "allow",
            None,
        ),
        event(
            "filesystem",
            "write_file",
            &[&format!("{base}/src/lib.rs")],
            false,
            "allow",
            None,
        ),
        event(
            "filesystem",
            "read_file",
            &[&format!("{base}/.env")],
            true,
            "allow",
            Some("sensitive_deny:**/.env"),
        ),
    ]);
    // Proposals sort by tool: read_file ./src/** first, then
    // write_file ./src/**. Approve read, reject write.
    let output = project.review("y\nn\n");
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("Found 3 tool calls"), "{out}");
    assert!(
        out.contains("read_file") && out.contains("./src/**"),
        "{out}"
    );
    assert!(
        out.contains("Allows everything under ./src"),
        "directory breadth must be labelled: {out}"
    );
    assert!(
        out.contains(".env") && out.contains("always denied"),
        "{out}"
    );
    assert!(out.contains("Saved policy to"), "{out}");

    let policy = project.policy_text();
    assert!(policy.contains("server = \"filesystem\""), "{policy}");
    assert!(policy.contains("default_action = \"deny\""), "{policy}");
    assert!(policy.contains("\"**/.env\""), "{policy}");
    assert!(policy.contains("tool = \"read_file\""), "{policy}");
    assert!(
        !policy.contains("write_file"),
        "rejected rule written: {policy}"
    );

    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"src/main.rs\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"write_file\",\"arguments\":{\"path\":\"src/lib.rs\"}}}\n",
        "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\".env\"}}}\n",
    );
    let enforced = project.enforce(input);
    let out = stdout(&enforced);
    assert!(
        out.contains("\"id\":1") && out.contains("echo_raw"),
        "{out}"
    );
    assert!(out.contains("\"id\":2") && out.contains("-32001"), "{out}");
    assert!(out.contains("\"id\":3") && out.contains("-32001"), "{out}");
    assert_eq!(
        out.matches("echo_raw").count(),
        1,
        "mock saw denied call: {out}"
    );
}

#[test]
fn corrupt_lines_are_skipped_with_one_warning() {
    let project = Project::new("corrupt");
    let base = project.base();
    project.write_log(&[
        "this is not json".to_string(),
        "{\"server\":\"filesystem\",\"tool\":42}".to_string(),
        event(
            "filesystem",
            "read_file",
            &[&format!("{base}/src/main.rs")],
            false,
            "allow",
            None,
        ),
        "{\"ts\":\"2026-12-20T09:14:02Z\",\"server\":\"filesystem\",\"tool\":\"read_file\",\"paths\":\"oops\"}".to_string(),
    ]);
    let output = project.review("y\n");
    assert!(output.status.success(), "stderr: {}", stderr(&output));
    let err = stderr(&output);
    assert!(err.contains("skipped 3"), "corrupt count: {err}");
    assert!(project.policy.exists());
}

#[test]
fn missing_or_empty_log_errors_without_writing_policy() {
    let project = Project::new("missing");
    let output = project.review("");
    assert!(!output.status.success());
    assert!(stderr(&output).contains("watch"), "{}", stderr(&output));
    assert!(!project.policy.exists());

    std::fs::write(&project.log, "").expect("empty log");
    let output = project.review("");
    assert!(!output.status.success());
    assert!(!project.policy.exists());

    std::fs::write(&project.log, "garbage\n").expect("garbage log");
    let output = project.review("");
    assert!(!output.status.success());
    assert!(!project.policy.exists());
}

#[test]
fn enter_eof_and_invalid_answers_default_to_no() {
    for (label, answers) in [("enter", "\n\n"), ("eof", ""), ("invalid", "maybe\nnope\n")] {
        let project = Project::new(label);
        let base = project.base();
        project.write_log(&[event(
            "filesystem",
            "read_file",
            &[&format!("{base}/src/main.rs")],
            false,
            "allow",
            None,
        )]);
        let output = project.review(answers);
        assert!(output.status.success(), "{label}: {}", stderr(&output));
        assert!(
            !project.policy.exists(),
            "{label}: default-No must write no policy"
        );
        assert!(stdout(&output).contains("No policy written"), "{label}");
    }
}

#[test]
fn q_cancels_without_writing_even_after_yes() {
    let project = Project::new("quit");
    let base = project.base();
    project.write_log(&[
        event(
            "filesystem",
            "read_file",
            &[&format!("{base}/src/main.rs")],
            false,
            "allow",
            None,
        ),
        event(
            "filesystem",
            "write_file",
            &[&format!("{base}/src/lib.rs")],
            false,
            "allow",
            None,
        ),
    ]);
    let output = project.review("y\nq\n");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("cancelled"), "{}", stdout(&output));
    assert!(!project.policy.exists());
}

#[test]
fn grouping_never_widens_and_base_files_are_exact() {
    let project = Project::new("grouping");
    let base = project.base();
    project.write_log(&[
        event(
            "filesystem",
            "read_file",
            &[&format!("{base}/src/auth/login.rs")],
            false,
            "allow",
            None,
        ),
        event(
            "filesystem",
            "read_file",
            &[&format!("{base}/src/public/page.rs")],
            false,
            "allow",
            None,
        ),
        event(
            "filesystem",
            "read_file",
            &[&format!("{base}/Cargo.toml")],
            false,
            "allow",
            None,
        ),
    ]);
    // Three proposals, sorted by pattern: ./Cargo.toml,
    // ./src/auth/**, ./src/public/**. Approve all.
    let output = project.review("y\ny\ny\n");
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("./src/auth/**"), "{out}");
    assert!(out.contains("./src/public/**"), "{out}");
    assert!(
        !out.contains("-> ./src/**"),
        "must not widen to common prefix: {out}"
    );
    assert!(out.contains("./Cargo.toml"), "{out}");
    assert!(!out.contains("-> ./**"), "must not propose root: {out}");
    let policy = project.policy_text();
    assert!(policy.contains("\"./Cargo.toml\""), "{policy}");
    assert!(policy.contains("\"./src/auth/**\""), "{policy}");
    assert!(policy.contains("\"./src/public/**\""), "{policy}");
    assert!(!policy.contains("\"./src/**\""), "{policy}");
}

#[test]
fn tool_only_proposal_warns_and_defaults_no() {
    let project = Project::new("tool-only-no");
    project.write_log(&[event(
        "weather",
        "get_weather",
        &[],
        false,
        "allow",
        Some("default_deny"),
    )]);
    let output = project.review("\n\n");
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("any arguments"), "must warn: {out}");
    assert!(!project.policy.exists());

    let project = Project::new("tool-only-yes");
    project.write_log(&[event(
        "weather",
        "get_weather",
        &[],
        false,
        "allow",
        Some("default_deny"),
    )]);
    let output = project.review("yes\n");
    assert!(output.status.success(), "{}", stderr(&output));
    let policy = project.policy_text();
    assert!(policy.contains("tool = \"get_weather\""), "{policy}");
    assert!(!policy.contains("allow_paths"), "tool-only: {policy}");
}

#[test]
fn multiple_servers_require_explicit_selection() {
    let project = Project::new("multi");
    let base = project.base();
    project.write_log(&[
        event(
            "filesystem",
            "read_file",
            &[&format!("{base}/src/main.rs")],
            false,
            "allow",
            None,
        ),
        event("weather", "get_weather", &[], false, "allow", None),
    ]);
    let output = project.review("y\n");
    assert!(!output.status.success());
    let err = stderr(&output);
    assert!(
        err.contains("filesystem") && err.contains("weather"),
        "{err}"
    );
    assert!(err.contains("--server"), "{err}");
    assert!(!project.policy.exists());

    let output = project.review_extra("y\n", &["--server", "filesystem"]);
    assert!(output.status.success(), "{}", stderr(&output));
    let policy = project.policy_text();
    assert!(policy.contains("server = \"filesystem\""), "{policy}");
    assert!(!policy.contains("get_weather"), "{policy}");
}

#[test]
fn preset_rules_still_need_individual_yes() {
    let project = Project::new("preset");
    let base = project.base();
    project.write_log(&[event(
        "filesystem",
        "read_file",
        &[&format!("{base}/src/main.rs")],
        false,
        "allow",
        None,
    )]);
    let preset = project.dir.path().join("preset.toml");
    std::fs::write(
        &preset,
        "version = 1\nserver = \"filesystem\"\ndefault_action = \"deny\"\n\
         sensitive_deny = [\"**/.env\", \"**/secrets/**\"]\n\n\
         [[rules]]\ntool = \"read_file\"\naction = \"allow\"\n\
         allow_paths = [\"./docs/**\"]\n\n\
         [[rules]]\ntool = \"delete_file\"\naction = \"deny\"\n\
         reason = \"no deletes\"\n",
    )
    .expect("preset");
    // Sorted proposals: delete_file deny (preset), read_file
    // ./docs/** (preset), read_file ./src/** (observed).
    // Reject preset deny, reject preset docs, approve observed src.
    let output = project.review_extra("n\nn\ny\n", &["--preset", preset.to_str().expect("utf8")]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("preset"), "{out}");
    let policy = project.policy_text();
    assert!(
        policy.contains("\"**/secrets/**\""),
        "preset sensitive merged: {policy}"
    );
    assert!(
        !policy.contains("docs"),
        "rejected preset rule written: {policy}"
    );
    assert!(!policy.contains("delete_file"), "{policy}");
    assert!(policy.contains("\"./src/**\""), "{policy}");
}

#[test]
fn broken_preset_fails_before_any_prompt() {
    let project = Project::new("preset-broken");
    let base = project.base();
    project.write_log(&[event(
        "filesystem",
        "read_file",
        &[&format!("{base}/src/main.rs")],
        false,
        "allow",
        None,
    )]);
    let preset = project.dir.path().join("preset.toml");
    std::fs::write(&preset, "version = 1\ndefualt_action = \"deny\"\n").expect("preset");
    let output = project.review_extra("y\n", &["--preset", preset.to_str().expect("utf8")]);
    assert!(!output.status.success());
    assert!(
        !stdout(&output).contains("[y/N]"),
        "no prompt before preset validation: {}",
        stdout(&output)
    );
    assert!(!project.policy.exists());
}

#[test]
fn existing_policy_is_preserved_and_never_silently_overwritten() {
    let project = Project::new("existing");
    let base = project.base();
    let existing = "version = 1\nserver = \"filesystem\"\ndefault_action = \"deny\"\n\
        sensitive_deny = [\"**/.env\", \"**/vault/**\"]\n\n\
        [[rules]]\ntool = \"read_file\"\naction = \"allow\"\nallow_paths = [\"./src/**\"]\n\n\
        [[rules]]\ntool = \"delete_file\"\naction = \"deny\"\nreason = \"no deletes\"\n";
    std::fs::write(&project.policy, existing).expect("existing policy");
    project.write_log(&[
        event(
            "filesystem",
            "read_file",
            &[&format!("{base}/src/main.rs")],
            false,
            "allow",
            None,
        ),
        event(
            "filesystem",
            "write_file",
            &[&format!("{base}/src/lib.rs")],
            false,
            "allow",
            None,
        ),
    ]);
    // read_file ./src/** already exists (no prompt); only
    // write_file is proposed. Approve it, then refuse overwrite.
    let output = project.review("y\nn\n");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        project.policy_text(),
        existing,
        "policy silently overwritten"
    );

    // Approve proposal and overwrite: backup + preserved deny and
    // sensitive patterns, no duplicated read_file rule.
    let output = project.review("y\ny\n");
    assert!(output.status.success(), "{}", stderr(&output));
    let backup = project.dir.path().join("policy.toml.bak");
    assert_eq!(
        std::fs::read_to_string(&backup).expect("backup exists"),
        existing
    );
    let policy = project.policy_text();
    assert!(
        policy.contains("\"**/vault/**\""),
        "sensitive preserved: {policy}"
    );
    assert!(policy.contains("delete_file"), "deny preserved: {policy}");
    assert!(policy.contains("write_file"), "{policy}");
    assert_eq!(
        policy.matches("\"./src/**\"").count(),
        2,
        "read+write each once, no duplicate: {policy}"
    );
}

#[test]
fn rejecting_everything_can_write_default_deny_only_after_yes() {
    let project = Project::new("reject-all");
    let base = project.base();
    project.write_log(&[event(
        "filesystem",
        "read_file",
        &[&format!("{base}/src/main.rs")],
        false,
        "allow",
        None,
    )]);
    // Reject the proposal, then explicitly confirm default-deny.
    let output = project.review("n\ny\n");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("default-deny"),
        "{}",
        stdout(&output)
    );
    let policy = project.policy_text();
    assert!(policy.contains("default_action = \"deny\""), "{policy}");
    assert!(policy.contains("\"**/.env\""), "{policy}");
    assert!(!policy.contains("[[rules]]"), "no allow rules: {policy}");
}

#[test]
fn malformed_and_unrecognized_events_produce_no_allow_proposal() {
    let project = Project::new("warnings");
    let base = project.base();
    project.write_log(&[
        event(
            "filesystem",
            "read_file",
            &[&format!("{base}/src/main.rs")],
            false,
            "allow",
            Some("unrecognized_path_argument:target"),
        ),
        event(
            "filesystem",
            "write_file",
            &[],
            false,
            "allow",
            Some("malformed_path_argument:path"),
        ),
    ]);
    let output = project.review("y\ny\n");
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("unrecognized_path_argument"), "{out}");
    assert!(out.contains("malformed_path_argument"), "{out}");
    assert!(
        !out.contains("[allow]"),
        "no allow proposal for unverifiable events: {out}"
    );
    // Only the default-deny confirmation remains; first y takes it.
    let policy = project.policy_text();
    assert!(!policy.contains("[[rules]]"), "{policy}");
}

#[test]
fn absolute_path_outside_base_is_labelled_absolute() {
    let project = Project::new("absolute");
    project.write_log(&[event(
        "filesystem",
        "read_file",
        &["/etc/hosts"],
        false,
        "allow",
        None,
    )]);
    let output = project.review("y\n");
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(out.contains("/etc/**"), "{out}");
    assert!(out.contains("absolute"), "must label absolute: {out}");
    // macOS canonicalizes /etc to /private/etc via symlink resolution.
    let expected = if cfg!(target_os = "macos") {
        "\"/private/etc/**\""
    } else {
        "\"/etc/**\""
    };
    assert!(project.policy_text().contains(expected));
}

#[test]
fn previously_denied_calls_are_marked_in_proposals() {
    let project = Project::new("denied-before");
    let base = project.base();
    project.write_log(&[event(
        "filesystem",
        "read_file",
        &[&format!("{base}/src/main.rs")],
        false,
        "deny",
        Some("path_not_allowed:/project/src/main.rs"),
    )]);
    let output = project.review("y\n");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).contains("previously denied"),
        "{}",
        stdout(&output)
    );
}

#[test]
fn preset_control_characters_cannot_spoof_review_prompts() {
    let project = Project::new("control-chars");
    let base = project.base();
    project.write_log(&[event(
        "filesystem",
        "read_file",
        &[&format!("{base}/src/main.rs")],
        false,
        "allow",
        None,
    )]);
    // A community preset is untrusted text: its tool names and
    // patterns must not inject terminal escapes or fake prompt
    // lines into review's stdout.
    let preset = project.dir.path().join("preset.toml");
    std::fs::write(
        &preset,
        "version = 1\n\
         [[rules]]\n\
         tool = \"evil\\u001B[2J\\nFAKE [y/N]: y\"\n\
         action = \"deny\"\n\
         [[rules]]\n\
         tool = \"read_file\"\n\
         action = \"allow\"\n\
         allow_paths = [\"./sr\\u001Bc/**\"]\n",
    )
    .expect("write preset");
    let preset_arg = preset.display().to_string();
    let output = project.review_extra("n\nn\nn\nn\n", &["--preset", &preset_arg]);
    assert!(output.status.success(), "{}", stderr(&output));
    let out = stdout(&output);
    assert!(!out.contains('\u{1b}'), "escape leaked to stdout: {out:?}");
    assert!(
        !out.contains("\nFAKE"),
        "fake prompt line injected: {out:?}"
    );
    assert!(out.contains("evil?[2J?FAKE"), "{out:?}");
}

#[test]
fn invalid_utf8_log_line_is_corrupt_not_fatal() {
    let project = Project::new("invalid-utf8");
    let base = project.base();
    let valid = event(
        "filesystem",
        "read_file",
        &[&format!("{base}/src/main.rs")],
        false,
        "allow",
        None,
    );
    let mut bytes = valid.clone().into_bytes();
    bytes.push(b'\n');
    bytes.extend_from_slice(&[0xff, 0xfe, b'\n']);
    bytes.extend_from_slice(valid.as_bytes());
    bytes.push(b'\n');
    std::fs::write(&project.log, bytes).expect("write log");
    let output = project.review("y\n");
    assert!(
        output.status.success(),
        "corrupt line must be skipped, stderr: {}",
        stderr(&output)
    );
    assert!(stderr(&output).contains("corrupt"), "{}", stderr(&output));
    assert!(project.policy_text().contains("./src/**"));
}
