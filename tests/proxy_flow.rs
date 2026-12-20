//! Stage 2 integration tests: pure stdio passthrough proxy.
//!
//! Seam under test is the public CLI: `mcp-lurk run -- <mock server>`
//! must forward stdin/stdout byte-for-byte, forward child stderr to
//! stderr only, propagate exit codes, and clean up the child on EOF
//! and signals. Watch logging / enforce / review are later stages and
//! are not exercised here (see watch_mode.rs / enforce_mode.rs).

use std::io::Write;
#[cfg(unix)]
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
#[cfg(unix)]
use std::process::Child;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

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

/// Run the proxy with the mock as child, feed `input`, close stdin,
/// and collect the full output.
fn run_proxy(extra_proxy_args: &[&str], mock_args: &[&str], input: &str) -> Output {
    let mock = mock_path();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mcp-lurk"));
    cmd.arg("run")
        .args(extra_proxy_args)
        .arg("--")
        .arg(&mock)
        .args(mock_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().expect("spawn mcp-lurk");
    child
        .stdin
        .as_mut()
        .expect("stdin piped")
        .write_all(input.as_bytes())
        .expect("write proxy stdin");
    // Dropping stdin (via wait_with_output taking it) sends EOF.
    child.wait_with_output().expect("wait for mcp-lurk")
}

#[test]
fn round_trip_initialize_tools_list_tools_call_byte_for_byte() {
    // Unusual spacing and key order on purpose: nothing may be
    // reformatted in either direction.
    let initialize = r#"{"id":1,  "method":"initialize","jsonrpc":"2.0","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}"#;
    let notification = r#"{"method":"notifications/initialized","jsonrpc":"2.0"}"#;
    let tools_list = r#"{"jsonrpc":"2.0","method":"tools/list",   "id":2}"#;
    let tools_call = r#"{"params":{"name":"echo","arguments":{"text":"hello"}},"id":3,"jsonrpc":"2.0","method":"tools/call"}"#;
    let input = format!("{initialize}\n{notification}\n{tools_list}\n{tools_call}\n");

    let output = run_proxy(&[], &[], &input);

    assert!(
        output.status.success(),
        "proxy should exit 0, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let raw_json = serde_json::Value::String(tools_call.to_string()).to_string();
    let expected = format!(
        "{{\"method\":\"notifications/message\",  \"jsonrpc\":\"2.0\",\"params\":{{\"level\":\"info\",\"data\":\"mock ready\"}}}}\n\
         {{\"result\":{{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{{}},\"serverInfo\":{{\"name\":\"mock-mcp-server\",\"version\":\"0.1.0\"}}}},  \"id\":1,\"jsonrpc\":\"2.0\"}}\n\
         {{\"jsonrpc\":\"2.0\",  \"id\":2,\"result\":{{\"tools\":[{{\"name\":\"echo\",\"description\":\"Echo text back\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"text\":{{\"type\":\"string\"}}}}}}}}]}}}}\n\
         {{\"jsonrpc\":\"2.0\",  \"id\":3,\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"hello\"}}],\"echo_raw\":{raw_json}}}}}\n"
    );
    assert_eq!(
        String::from_utf8(output.stdout).expect("stdout is utf-8"),
        expected,
        "stdout must be the child's bytes, unchanged"
    );
}

#[test]
fn watch_mode_passthrough_still_byte_for_byte() {
    // Watch logging itself is covered in tests/watch_mode.rs; here we
    // only prove watch does not disturb the forwarded stream. The log
    // goes to a temp path so the repo tree stays clean.
    let log = std::env::temp_dir().join(format!(
        "mcp-lurk-proxy-flow-watch-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&log);
    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let log_arg = log.display().to_string();
    let output = run_proxy(
        &["--mode", "watch", "--log", &log_arg],
        &[],
        &format!("{initialize}\n"),
    );
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout is utf-8");
    assert!(stdout.contains("\"id\":1"), "{stdout}");
    let stderr = String::from_utf8(output.stderr).expect("stderr is utf-8");
    assert!(
        stderr.contains("watch mode"),
        "watch must announce its event log on stderr: {stderr}"
    );
    let _ = std::fs::remove_file(&log);
}

#[test]
fn malformed_line_forwarded_unchanged() {
    let malformed = "this is {not json at all";
    let initialize = r#"{"jsonrpc":"2.0","id":9,"method":"initialize","params":{}}"#;
    let output = run_proxy(&[], &[], &format!("{malformed}\n{initialize}\n"));
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("stdout is utf-8");
    let mut lines = stdout.lines();
    assert_eq!(
        lines.next(),
        Some(malformed),
        "malformed bytes must round-trip verbatim: {stdout}"
    );
    assert!(
        stdout.contains("\"id\":9"),
        "proxy must keep working after a malformed line: {stdout}"
    );
}

#[test]
fn child_stderr_goes_to_stderr_never_stdout() {
    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let output = run_proxy(&[], &[], &format!("{initialize}\n"));
    assert!(output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("stderr is utf-8");
    assert!(
        stderr.contains("mock-mcp-server: ready"),
        "child stderr must be forwarded: {stderr}"
    );
    let stdout = String::from_utf8(output.stdout).expect("stdout is utf-8");
    assert!(
        !stdout.contains("mock-mcp-server:"),
        "child stderr markers must never appear on stdout: {stdout}"
    );
}

#[test]
fn eof_closes_child_and_propagates_exit_code() {
    let initialize = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    let output = run_proxy(&[], &["--exit-code", "7"], &format!("{initialize}\n"));
    assert_eq!(
        output.status.code(),
        Some(7),
        "child exit code must propagate, stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr is utf-8");
    assert!(
        stderr.contains("stdin EOF, exiting 7"),
        "child must observe EOF on its stdin: {stderr}"
    );
}

#[test]
fn missing_command_fails_clean_with_empty_stdout() {
    let output = Command::new(env!("CARGO_BIN_EXE_mcp-lurk"))
        .args(["run", "--", "/definitely/not/a-real-mcp-server-xyz"])
        .stdin(Stdio::null())
        .output()
        .expect("run mcp-lurk");
    assert!(!output.status.success(), "spawn failure must exit non-zero");
    assert!(
        output.stdout.is_empty(),
        "stdout is sacred even on spawn failure"
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr is utf-8");
    assert!(
        stderr.contains("a-real-mcp-server-xyz"),
        "error must name the command: {stderr}"
    );
}

#[test]
fn enforce_mode_without_policy_refuses_to_proxy_unguarded() {
    let mock = mock_path();
    let output = Command::new(env!("CARGO_BIN_EXE_mcp-lurk"))
        .args([
            "run",
            "--mode",
            "enforce",
            "--policy",
            "/nonexistent/mcp-lurk-policy.toml",
            "--",
        ])
        .arg(&mock)
        .stdin(Stdio::null())
        .output()
        .expect("run mcp-lurk");
    assert!(!output.status.success(), "enforce without policy must fail");
    assert!(output.stdout.is_empty(), "stdout must stay clean");
    let stderr = String::from_utf8(output.stderr).expect("stderr is utf-8");
    assert!(
        stderr.contains("policy") && !stderr.contains("mock-mcp-server: ready"),
        "child must not spawn unguarded: {stderr}"
    );
}

/// Spawn the proxy with stdin held open, wait until the mock's stderr
/// marker proves the child is up (and signal handlers, registered
/// before spawn, are live), then signal the proxy.
#[cfg(unix)]
fn signal_proxy(signal: &str) -> std::process::ExitStatus {
    let mock = mock_path();
    let mut child: Child = Command::new(env!("CARGO_BIN_EXE_mcp-lurk"))
        .arg("run")
        .arg("--")
        .arg(&mock)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-lurk");

    // Synchronize on the child's stderr marker instead of sleeping.
    let stderr = child.stderr.take().expect("stderr piped");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    loop {
        line.clear();
        let read = reader.read_line(&mut line).expect("read proxy stderr");
        assert!(read > 0, "proxy stderr closed before mock was ready");
        if line.contains("mock-mcp-server: ready") {
            break;
        }
    }

    let pid = child.id().to_string();
    let killed = Command::new("kill")
        .args([signal, &pid])
        .status()
        .expect("run kill");
    assert!(killed.success(), "kill {signal} {pid} failed");

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait proxy") {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "proxy did not exit within 10s after {signal} (zombie child?)"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[test]
fn sigterm_terminates_proxy_and_child() {
    let status = signal_proxy("-TERM");
    assert_eq!(
        status.code(),
        Some(143),
        "SIGTERM must exit 128+15 after terminating the child"
    );
}

#[cfg(unix)]
#[test]
fn sigint_terminates_proxy_and_child() {
    let status = signal_proxy("-INT");
    assert_eq!(
        status.code(),
        Some(130),
        "SIGINT must exit 128+2 after terminating the child"
    );
}

#[test]
fn child_exiting_first_ends_proxy_without_client_eof() {
    // Client stdin stays open; the proxy must still notice the child
    // is gone, propagate its exit code, and not hang or zombie.
    let mock = mock_path();
    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-lurk"))
        .arg("run")
        .arg("--")
        .arg(&mock)
        .args(["--exit-immediately", "--exit-code", "3"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-lurk");
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = child.try_wait().expect("try_wait proxy") {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "proxy hung after child exited first"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status.code(), Some(3));
}

/// Wait up to `secs` for the proxy to exit; kill it on timeout so a
/// regression fails the test instead of hanging the suite.
#[cfg(unix)]
fn wait_with_deadline(child: &mut Child, secs: u64) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        if let Some(status) = child.try_wait().expect("try_wait proxy") {
            return Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(unix)]
#[test]
fn enforce_child_closing_stdout_but_staying_alive_does_not_hang() {
    // The child closes its stdout (so it can never answer) but
    // stays alive, and the client stdin stays open. Passthrough
    // and watch notice the stdout EOF and terminate the child;
    // enforce must too, not hang until client EOF or a signal.
    let dir = std::env::temp_dir().join(format!(
        "mcp-lurk-proxy-flow-enforce-stdout-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let policy = dir.join("policy.toml");
    std::fs::write(&policy, "version = 1\ndefault_action = \"deny\"\n").expect("policy");
    let log = dir.join("events.jsonl");
    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-lurk"))
        .args(["run", "--mode", "enforce", "--policy"])
        .arg(&policy)
        .arg("--log")
        .arg(&log)
        .args(["--", "sh", "-c", "exec 1>&-; exec sleep 30"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-lurk");
    // Client stdin deliberately held open in `child.stdin`.
    let status = wait_with_deadline(&mut child, 10);
    let _ = std::fs::remove_dir_all(&dir);
    let status = status.expect("enforce proxy hung after child closed stdout");
    assert_eq!(status.code(), Some(1));
}

#[cfg(unix)]
#[test]
fn client_eof_then_child_closing_stdout_does_not_hang() {
    // Client EOF first; the child ignores stdin EOF, then closes
    // stdout and stays alive. The proxy must not wait forever for
    // a child that can no longer answer.
    let mut child = Command::new(env!("CARGO_BIN_EXE_mcp-lurk"))
        .args(["run", "--", "sh", "-c", "sleep 1; exec 1>&-; exec sleep 30"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn mcp-lurk");
    drop(child.stdin.take());
    let status = wait_with_deadline(&mut child, 10)
        .expect("proxy hung waiting for a stdout-closed child after client EOF");
    assert_eq!(status.code(), Some(1));
}

// Linux only: /dev/full does not exist on macOS.
#[cfg(target_os = "linux")]
#[test]
fn broken_stderr_does_not_panic_the_proxy() {
    // Diagnostics are best-effort: a stderr that cannot be written
    // (/dev/full) must not panic (exit 101) on the spawn-failure
    // path; stdout stays clean and the exit code stays 1.
    let dev_full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .expect("open /dev/full");
    let output = Command::new(env!("CARGO_BIN_EXE_mcp-lurk"))
        .args(["run", "--", "/definitely/not/a-real-mcp-server-xyz"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(dev_full)
        .output()
        .expect("run mcp-lurk");
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
}
