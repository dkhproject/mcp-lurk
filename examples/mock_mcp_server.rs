//! Deterministic mock MCP server for mcp-lurk integration tests.
//!
//! This is a test helper shipped as a Cargo *example* so it is never
//! part of the published `mcp-lurk` binary or library API. It speaks
//! just enough line-delimited JSON-RPC over stdio to prove the proxy
//! forwards bytes unchanged:
//!
//! - `initialize` first emits a server->client notification, then a
//!   fixed response. Both use deliberately unusual spacing and key
//!   order so tests can prove byte-for-byte forwarding.
//! - `tools/list` returns one `echo` tool.
//! - `tools/call` returns the argument text plus `echo_raw`, the exact
//!   raw request line it received, so tests can prove the request was
//!   not reformatted on its way through the proxy.
//! - Notifications (no `id`) get no response, only a stderr marker.
//! - A malformed (non-JSON) line is echoed back verbatim, so tests can
//!   prove malformed bytes are forwarded untouched in both directions.
//! - Markers go to stderr, proving stderr is forwarded separately and
//!   never lands on stdout.
//!
//! `--exit-code <n>` makes the mock exit with code `n` on stdin EOF
//! (default 0), for exit-code propagation tests.
//! `--exit-immediately` exits right away (with `--exit-code`), for
//! child-exits-first tests.

use std::io::{BufRead, Write};

fn main() {
    let mut exit_code = 0i32;
    let args: Vec<String> = std::env::args().collect();
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--exit-code"
            && let Some(value) = args.get(i + 1)
        {
            exit_code = value.parse().unwrap_or(0);
            i += 1;
        }
        i += 1;
    }

    if args.iter().any(|a| a == "--exit-immediately") {
        eprintln!("mock-mcp-server: exiting immediately {exit_code}");
        std::process::exit(exit_code);
    }

    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout().lock();
    eprintln!("mock-mcp-server: ready");

    for line in stdin.lock().lines() {
        let line = match line {
            Ok(line) => line,
            Err(_) => break,
        };
        if line.trim().is_empty() {
            continue;
        }
        let parsed: Result<serde_json::Value, _> = serde_json::from_str(&line);
        let value = match parsed {
            Ok(value) => value,
            Err(_) => {
                // Malformed line: echo verbatim so tests can prove the
                // proxy forwarded it byte-for-byte in both directions.
                eprintln!("mock-mcp-server: malformed line echoed");
                let _ = writeln!(stdout, "{line}");
                let _ = stdout.flush();
                continue;
            }
        };

        let method = value.get("method").and_then(|m| m.as_str()).unwrap_or("");
        let id = value.get("id").cloned();
        eprintln!("mock-mcp-server: received {method}");

        let Some(id) = id else {
            // Notification: no response, per JSON-RPC.
            continue;
        };
        let id_json = id.to_string();

        match method {
            "initialize" => {
                // Server->client notification first, unusual spacing and
                // key order on purpose (byte-for-byte proof).
                let _ = writeln!(
                    stdout,
                    "{{\"method\":\"notifications/message\",  \"jsonrpc\":\"2.0\",\"params\":{{\"level\":\"info\",\"data\":\"mock ready\"}}}}"
                );
                let _ = writeln!(
                    stdout,
                    "{{\"result\":{{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{{}},\"serverInfo\":{{\"name\":\"mock-mcp-server\",\"version\":\"0.1.0\"}}}},  \"id\":{id_json},\"jsonrpc\":\"2.0\"}}"
                );
            }
            "tools/list" => {
                let _ = writeln!(
                    stdout,
                    "{{\"jsonrpc\":\"2.0\",  \"id\":{id_json},\"result\":{{\"tools\":[{{\"name\":\"echo\",\"description\":\"Echo text back\",\"inputSchema\":{{\"type\":\"object\",\"properties\":{{\"text\":{{\"type\":\"string\"}}}}}}}}]}}}}"
                );
            }
            "tools/call" => {
                let text = value
                    .pointer("/params/arguments/text")
                    .and_then(|t| t.as_str())
                    .unwrap_or("ok");
                let text_json = serde_json::Value::String(text.to_string()).to_string();
                let raw_json = serde_json::Value::String(line.clone()).to_string();
                let _ = writeln!(
                    stdout,
                    "{{\"jsonrpc\":\"2.0\",  \"id\":{id_json},\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{text_json}}}],\"echo_raw\":{raw_json}}}}}"
                );
            }
            _ => {
                let _ = writeln!(
                    stdout,
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id_json},\"error\":{{\"code\":-32601,\"message\":\"method not found\"}}}}"
                );
            }
        }
        let _ = stdout.flush();
    }

    eprintln!("mock-mcp-server: stdin EOF, exiting {exit_code}");
    std::process::exit(exit_code);
}
