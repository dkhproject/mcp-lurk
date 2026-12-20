//! CLI-shape integration tests.
//!
//! These test the CLI surface (`--help`, `--version`, enforce
//! failing fast without a policy, review failing fast without an
//! event log) and that the shipped preset is valid TOML matching
//! the policy shape in SPEC.md. Proxy behaviour lives in
//! `tests/proxy_flow.rs`, `tests/watch_mode.rs`, and
//! `tests/enforce_mode.rs`; review behaviour in
//! `tests/review_mode.rs`.

use std::process::{Command, Output};

fn run_cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mcp-lurk"))
        .args(args)
        .output()
        .expect("failed to run mcp-lurk binary")
}

#[test]
fn help_lists_run_and_review() {
    let output = run_cli(&["--help"]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("help is utf-8");
    assert!(stdout.contains("run"), "help should list `run`: {stdout}");
    assert!(
        stdout.contains("review"),
        "help should list `review`: {stdout}"
    );
}

#[test]
fn version_reports_package_name() {
    let output = run_cli(&["--version"]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("version is utf-8");
    assert!(
        stdout.starts_with("mcp-lurk "),
        "unexpected version output: {stdout}"
    );
}

#[test]
fn run_enforce_without_policy_fails_fast_and_keeps_stdout_clean() {
    // Enforce exists (see enforce_mode.rs), but without a policy it
    // must refuse rather than proxy unguarded.
    let output = run_cli(&[
        "run",
        "--mode",
        "enforce",
        "--policy",
        "/nonexistent/mcp-lurk-policy.toml",
        "--",
        "some-mcp-server",
    ]);
    assert!(!output.status.success(), "enforce without policy must fail");
    assert!(
        output.stdout.is_empty(),
        "stdout is sacred: failure must write nothing there"
    );
    let stderr = String::from_utf8(output.stderr).expect("stderr is utf-8");
    assert!(
        stderr.contains("--mode watch") && stderr.contains("review"),
        "error must instruct watch + review first: {stderr}"
    );
}

#[test]
fn review_without_event_log_fails_fast_and_keeps_stdout_clean() {
    let output = run_cli(&["review", "--log", "/nonexistent/mcp-lurk-events.jsonl"]);
    assert!(!output.status.success(), "review without a log must fail");
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).expect("stderr is utf-8");
    assert!(stderr.contains("--mode watch"), "{stderr}");
}

#[test]
fn review_help_lists_server_and_cwd() {
    let output = run_cli(&["review", "--help"]);
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout).expect("help is utf-8");
    assert!(stdout.contains("--server"), "{stdout}");
    assert!(stdout.contains("--cwd"), "{stdout}");
    assert!(stdout.contains("--preset"), "{stdout}");
}

#[test]
fn filesystem_basic_preset_is_valid_policy_toml() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/presets/filesystem-basic.toml");
    let text = std::fs::read_to_string(path).expect("preset exists");
    let value: toml::Value = toml::from_str(&text).expect("preset is valid TOML");
    assert_eq!(value["version"].as_integer(), Some(1));
    assert_eq!(value["server"].as_str(), Some("filesystem"));
    assert_eq!(value["default_action"].as_str(), Some("deny"));
    let sensitive = value["sensitive_deny"]
        .as_array()
        .expect("sensitive_deny is an array");
    assert!(
        sensitive.iter().any(|p| p.as_str() == Some("**/.env")),
        "preset must hard-block .env"
    );
    let rules = value["rules"].as_array().expect("rules is an array");
    assert!(!rules.is_empty());
    for rule in rules {
        assert!(rule["tool"].as_str().is_some(), "every rule names a tool");
        assert_eq!(rule["action"].as_str(), Some("allow"));
        // Preset path rules must never be an empty allow_paths (SPEC 4.2:
        // empty is a parse error, tool-only means the key is absent).
        if let Some(paths) = rule.get("allow_paths") {
            assert!(
                !paths
                    .as_array()
                    .expect("allow_paths is an array")
                    .is_empty(),
                "allow_paths must not be empty"
            );
        }
    }
}
