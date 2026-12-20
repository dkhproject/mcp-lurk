//! Stdio proxy between the AI client and the child MCP server.
//!
//! Modes (SPEC.md sections 2, 4.2-4.5):
//! - Passthrough (no `--mode`): bytes copied raw both ways.
//! - Watch: forwarding unchanged and nothing blocked; the stdin
//!   stream is inspected line by line *after* forwarding and each
//!   `tools/call` is recorded to `events.jsonl`.
//! - Enforce: the stdin stream is gated line by line *before*
//!   forwarding. Allowed lines pass byte-for-byte; a denied
//!   `tools/call` never reaches the child and is answered with a
//!   synthetic JSON-RPC error `-32001`; malformed lines (unparseable,
//!   non-object/batch, duplicate keys, oversized) fail closed and
//!   are dropped, never forwarded. Child stdout and synthetic deny
//!   responses share one writer task, so lines can never interleave
//!   or corrupt each other, and a deny response is held until
//!   responses to earlier forwarded requests have been written.
//!
//! Lifecycle (SPEC.md section 5):
//! - Client EOF on stdin closes the child's stdin; the proxy then
//!   waits for the child and exits with the child's exit code.
//! - `SIGINT` / `SIGTERM` close the child's stdin (the graceful MCP
//!   shutdown signal), give the child a short grace period to exit,
//!   then kill it if needed and reap it — no zombie is left. The
//!   proxy exits `128 + signal` (130 for SIGINT, 143 for SIGTERM).
//! - If the child exits first, remaining stdout/stderr is drained
//!   briefly and the child's exit code is propagated. A child killed
//!   by a signal maps to `128 + signal` on Unix, else 1.
//! - Spawn failure is an error: message on stderr, non-zero exit,
//!   stdout untouched.
//!
//! stdout is sacred (`AGENTS.md`): the only bytes written there are
//! the child's own stdout bytes and synthetic `-32001` deny errors.
//! All diagnostics go to stderr.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::process::ExitStatus;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::event::{EventLog, evaluate_call};
use crate::policy::{Policy, SensitiveMatcher};

/// How long the child gets to exit on stdin EOF after a signal before
/// it is killed.
const SIGNAL_GRACE: Duration = Duration::from_secs(3);
/// How long to drain child stdout/stderr after the child has exited
/// (a grandchild holding the pipe open must not hang the proxy).
const DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Lines longer than this are not inspected, bounding memory on
/// pathological input. Watch mode forwards them unlogged; enforce
/// mode drops them (fail-closed: an uninspectable line cannot be
/// verified as a non-tool message).
const MAX_INSPECT_LINE: usize = 16 * 1024 * 1024;

/// Bound on request ids tracked for synthetic-response ordering
/// and on queued synthetic responses. A long session (or a child
/// that never responds) must not grow these without limit; past
/// the bound, ordering for the oldest requests is given up —
/// delivery and bounded memory win over perfect order. MCP
/// clients pipeline far fewer concurrent requests than this.
const MAX_TRACKED_IDS: usize = 1024;

/// Watch-mode configuration: where events go and how `would_deny`
/// is evaluated (full policy when one was given, else the
/// sensitive-only check). The log is opened by the caller before
/// spawning, so an unwritable log fails fast.
pub struct WatchConfig {
    pub log: EventLog,
    pub server: String,
    pub base_dir: PathBuf,
    pub sensitive: SensitiveMatcher,
    pub policy: Option<Policy>,
}

/// Enforce-mode configuration: the compiled policy every
/// `tools/call` is judged against, plus the event log recording
/// allow and deny decisions. Policy and log are loaded/opened by
/// the caller before spawning (fail-fast).
pub struct EnforceConfig {
    pub log: EventLog,
    pub server: String,
    pub base_dir: PathBuf,
    pub policy: Policy,
}

/// Forwarding tasks plus enforce-mode extras (reader task and
/// synthetic-flush sender); see `run_proxy`.
type ProxyTasks = (
    JoinHandle<()>,
    JoinHandle<()>,
    Option<JoinHandle<()>>,
    Option<mpsc::UnboundedSender<StdoutMsg>>,
);

/// How `run_proxy` treats the stdin stream.
pub enum ProxyMode {
    Passthrough,
    Watch(WatchConfig),
    Enforce(EnforceConfig),
}

/// Run `command` as the child MCP server and proxy stdio according
/// to `mode`. Forwarding is byte-for-byte for every line that is
/// forwarded; enforce mode additionally blocks denied `tools/call`s
/// and drops malformed lines (see module docs).
///
/// Returns the process exit code the proxy itself should exit with
/// (the child's code, or `128 + signal` when a signal ended the run).
pub async fn run_proxy(command: &[String], mode: ProxyMode) -> Result<i32> {
    let (program, args) = command
        .split_first()
        .context("no child MCP server command given after `--`")?;

    // Register signal handlers before spawning, so a signal arriving
    // during startup is handled by us (and the child cleaned up)
    // instead of killing the proxy and orphaning the child.
    let mut signals = SignalWatcher::new()?;

    let mut child = Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .with_context(|| format!("failed to spawn child MCP server `{program}`"))?;

    let child_stdin = child.stdin.take().context("child stdin not piped")?;
    let child_stdout = child.stdout.take().context("child stdout not piped")?;
    let child_stderr = child.stderr.take().context("child stderr not piped")?;

    // stdin -> child stdin, and child stdout -> stdout. In enforce
    // mode both directions meet in one stdout writer task (see
    // module docs); otherwise each direction is a raw copy. When
    // our stdin reaches EOF (or errors), the stdin task ends and
    // drops child stdin, signalling EOF to the child — the normal
    // MCP shutdown path.
    // In enforce mode the child-stdout reader is tracked
    // separately from the writer task: the writer only ends when
    // both the gate and the reader drop their senders, so watching
    // the writer alone would miss "child closed stdout but stayed
    // alive" while client stdin is still open. `flush_tx` lets
    // shutdown paths force queued synthetic deny responses out
    // even if a grandchild keeps the child's stdout pipe open.
    let (mut stdin_task, mut stdout_task, mut reader_task, mut flush_tx): ProxyTasks = match mode {
        ProxyMode::Passthrough => {
            let stdin_task = tokio::spawn(async move {
                let mut input = tokio::io::stdin();
                let mut child_stdin = child_stdin;
                if let Err(error) = copy(&mut input, &mut child_stdin).await {
                    diag!("mcp-lurk: stdin forwarding ended: {error}");
                }
                let _ = child_stdin.shutdown().await;
            });
            (stdin_task, spawn_stdout_copy(child_stdout), None, None)
        }
        ProxyMode::Watch(config) => {
            let stdin_task = tokio::spawn(async move {
                let mut input = tokio::io::stdin();
                let mut child_stdin = child_stdin;
                forward_and_inspect(&mut input, &mut child_stdin, config).await;
                let _ = child_stdin.shutdown().await;
            });
            (stdin_task, spawn_stdout_copy(child_stdout), None, None)
        }
        ProxyMode::Enforce(config) => {
            let (tx, rx) = mpsc::unbounded_channel::<StdoutMsg>();
            let writer_task = tokio::spawn(stdout_writer(rx));
            let reader_task = tokio::spawn(child_stdout_reader(child_stdout, tx.clone()));
            let flush_tx = tx.clone();
            let stdin_task = tokio::spawn(async move {
                let mut input = tokio::io::stdin();
                let mut child_stdin = child_stdin;
                enforce_gate(&mut input, &mut child_stdin, config, tx).await;
                let _ = child_stdin.shutdown().await;
            });
            (stdin_task, writer_task, Some(reader_task), Some(flush_tx))
        }
    };

    // child stderr -> stderr, so server diagnostics stay visible but
    // can never corrupt the JSON-RPC stream on stdout.
    let mut stderr_task: JoinHandle<()> = tokio::spawn(async move {
        let mut child_stderr = child_stderr;
        let mut output = tokio::io::stderr();
        let _ = copy(&mut child_stderr, &mut output).await;
        let _ = output.flush().await;
    });

    enum Event {
        ChildExited(ExitStatus),
        StdinDone,
        /// Stdout copy/writer task ended (child stdout EOF in
        /// passthrough/watch; gate+reader done in enforce).
        StdoutDone,
        /// Enforce reader saw child stdout EOF; writer still alive.
        ChildStdoutDone,
        Signal(i32),
    }

    let first = tokio::select! {
        status = child.wait() => match status {
            Ok(status) => Event::ChildExited(status),
            Err(error) => {
                stdin_task.abort();
                stdout_task.abort();
                if let Some(reader_task) = &reader_task {
                    reader_task.abort();
                }
                stderr_task.abort();
                return Err(error).context("failed waiting for child MCP server");
            }
        },
        _ = &mut stdin_task => Event::StdinDone,
        _ = &mut stdout_task => Event::StdoutDone,
        _ = async {
            match &mut reader_task {
                Some(task) => {
                    let _ = task.await;
                }
                None => std::future::pending::<()>().await,
            }
        } => Event::ChildStdoutDone,
        signal = signals.recv() => Event::Signal(signal),
    };

    // Force any queued synthetic deny responses out before draining
    // the writer, then drop our sender so the writer can end once
    // the gate and reader are done too.
    macro_rules! flush_synthetics {
        () => {
            if let Some(tx) = flush_tx.take() {
                let _ = tx.send(StdoutMsg::ChildEof);
            }
        };
    }
    // The reader queues its own ChildEof behind every child segment
    // it forwards, so when the reader finishes naturally the writer
    // already releases queued synthetics in request order. Sending
    // a second ChildEof from here could overtake a segment the
    // reader has read but not yet queued, answering a denied call
    // before an earlier allowed one. Only force the flush when the
    // reader is stuck (a grandchild holding the stdout pipe); the
    // reader is drained first, with a timeout, in those paths.
    macro_rules! drop_flush_sender {
        () => {{
            let _ = flush_tx.take();
        }};
    }
    macro_rules! drain_reader_then_flush {
        () => {
            match &mut reader_task {
                Some(task) => {
                    if task.is_finished() {
                        // Already polled to completion by the main
                        // select; its ChildEof is queued in order.
                        drop_flush_sender!();
                    } else if tokio::time::timeout(DRAIN_GRACE, &mut *task).await.is_err() {
                        task.abort();
                        flush_synthetics!();
                    } else {
                        drop_flush_sender!();
                    }
                }
                None => drop_flush_sender!(),
            }
        };
    }

    let writer_done = matches!(first, Event::StdoutDone);
    let exit_code = match first {
        Event::ChildExited(status) => {
            // Child is gone; stop feeding it and drain what it left
            // in the pipes so no output is lost.
            stdin_task.abort();
            drain_reader_then_flush!();
            drain(&mut stdout_task).await;
            drain(&mut stderr_task).await;
            exit_code_from_status(status)
        }
        Event::StdinDone => {
            // Client EOF: child stdin is already closed by the stdin
            // task. Wait for natural exit, but still honour signals
            // and a child that closes stdout yet stays alive (it can
            // never answer again; waiting would hang forever).
            tokio::select! {
                status = child.wait() => {
                    let status = status.context("failed waiting for child MCP server")?;
                    drain_reader_then_flush!();
                    drain(&mut stdout_task).await;
                    drain(&mut stderr_task).await;
                    exit_code_from_status(status)
                }
                _ = async {
                    if !stdout_task.is_finished() {
                        let _ = (&mut stdout_task).await;
                    }
                } => {
                    match tokio::time::timeout(SIGNAL_GRACE, child.wait()).await {
                        Ok(Ok(status)) => {
                            drain(&mut stderr_task).await;
                            exit_code_from_status(status)
                        }
                        _ => {
                            terminate_child(&mut child).await;
                            drain(&mut stderr_task).await;
                            1
                        }
                    }
                }
                _ = async {
                    match &mut reader_task {
                        // Already polled to completion by the first
                        // select: fire without polling the handle
                        // again (that panics).
                        Some(task) if task.is_finished() => {}
                        Some(task) => {
                            let _ = task.await;
                        }
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    // Enforce: child stdout EOF after client EOF.
                    // The writer cannot end while `flush_tx` is
                    // held, so this reader branch is the signal.
                    let code = match tokio::time::timeout(SIGNAL_GRACE, child.wait()).await {
                        Ok(Ok(status)) => exit_code_from_status(status),
                        _ => {
                            terminate_child(&mut child).await;
                            1
                        }
                    };
                    drain_reader_then_flush!();
                    drain(&mut stdout_task).await;
                    drain(&mut stderr_task).await;
                    code
                }
                signal = signals.recv() => {
                    terminate_child(&mut child).await;
                    drain_reader_then_flush!();
                    drain(&mut stdout_task).await;
                    drain(&mut stderr_task).await;
                    128 + signal
                }
            }
        }
        Event::StdoutDone | Event::ChildStdoutDone => {
            // Child closed its stdout (exiting, or broken pipe on our
            // side). Close its stdin via the stdin task and reap it.
            stdin_task.abort();
            let code = match tokio::time::timeout(SIGNAL_GRACE, child.wait()).await {
                Ok(Ok(status)) => exit_code_from_status(status),
                _ => {
                    terminate_child(&mut child).await;
                    1
                }
            };
            if !writer_done {
                // Enforce writer is still alive; let it flush queued
                // synthetic responses, then drain it.
                drain_reader_then_flush!();
                drain(&mut stdout_task).await;
            }
            drain(&mut stderr_task).await;
            code
        }
        Event::Signal(signal) => {
            // Abort the stdin task first: dropping child stdin gives
            // the child its graceful EOF shutdown signal.
            stdin_task.abort();
            terminate_child(&mut child).await;
            drain_reader_then_flush!();
            drain(&mut stdout_task).await;
            drain(&mut stderr_task).await;
            128 + signal
        }
    };
    if let Some(reader_task) = &reader_task {
        reader_task.abort();
    }

    Ok(exit_code)
}

/// Watch-mode stdin forwarding: every chunk is written to the child
/// first (byte-for-byte, flushed), then complete lines are inspected
/// for `tools/call` events. Inspection can therefore never alter,
/// hold, or reorder the stream; a logging failure warns once on
/// stderr and forwarding continues.
async fn forward_and_inspect(
    input: &mut tokio::io::Stdin,
    child_stdin: &mut ChildStdin,
    mut config: WatchConfig,
) {
    let mut inspector = Inspector::default();
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        match input.read(&mut buffer).await {
            Ok(0) => break, // client EOF
            Ok(n) => {
                let chunk = &buffer[..n];
                if let Err(error) = child_stdin.write_all(chunk).await {
                    diag!("mcp-lurk: stdin forwarding ended: {error}");
                    break;
                }
                let _ = child_stdin.flush().await;
                inspector.feed(chunk, &mut config);
            }
            Err(error) => {
                diag!("mcp-lurk: stdin forwarding ended: {error}");
                break;
            }
        }
    }
    inspector.finish(&mut config);
}

/// Line splitter + event recorder for the watch-mode stdin stream.
#[derive(Default)]
struct Inspector {
    pending: Vec<u8>,
    /// Bytes of `pending` already known to contain no newline, so
    /// a long line is not rescanned from the start on every chunk.
    scanned: usize,
    discarding_oversized: bool,
    malformed_lines: usize,
    uninspected_lines: usize,
    warned_malformed: bool,
    warned_log_failure: bool,
}

impl Inspector {
    fn feed(&mut self, chunk: &[u8], config: &mut WatchConfig) {
        self.pending.extend_from_slice(chunk);
        loop {
            if self.discarding_oversized {
                match self.pending.iter().position(|&b| b == b'\n') {
                    Some(index) => {
                        self.pending.drain(..=index);
                        self.scanned = 0;
                        self.discarding_oversized = false;
                    }
                    None => {
                        self.pending.clear();
                        self.scanned = 0;
                        return;
                    }
                }
                continue;
            }
            match self.pending[self.scanned..]
                .iter()
                .position(|&b| b == b'\n')
                .map(|index| index + self.scanned)
            {
                Some(index) => {
                    let line: Vec<u8> = self.pending.drain(..=index).collect();
                    self.scanned = 0;
                    self.inspect_line(&line[..line.len() - 1], config);
                }
                None => {
                    self.scanned = self.pending.len();
                    if self.pending.len() > MAX_INSPECT_LINE {
                        // Forwarded already; too long to inspect
                        // without unbounded buffering. Skip to the
                        // next newline and say so once.
                        self.pending.clear();
                        self.scanned = 0;
                        self.discarding_oversized = true;
                        self.uninspected_lines += 1;
                        diag!(
                            "mcp-lurk: watch mode: line over {} MiB forwarded \
                             without inspection",
                            MAX_INSPECT_LINE / (1024 * 1024)
                        );
                    }
                    return;
                }
            }
        }
    }

    /// At client EOF, inspect a final line that had no newline and
    /// summarize malformed/uninspected lines (one summary, not spam
    /// per line).
    fn finish(&mut self, config: &mut WatchConfig) {
        if !self.discarding_oversized && !self.pending.is_empty() {
            let line = std::mem::take(&mut self.pending);
            self.inspect_line(&line, config);
        }
        if self.malformed_lines > 1 {
            diag!(
                "mcp-lurk: watch mode: {} malformed lines forwarded unlogged",
                self.malformed_lines
            );
        }
        if self.uninspected_lines > 1 {
            diag!(
                "mcp-lurk: watch mode: {} oversized lines forwarded uninspected",
                self.uninspected_lines
            );
        }
    }

    fn inspect_line(&mut self, line: &[u8], config: &mut WatchConfig) {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.iter().all(|b| b.is_ascii_whitespace()) {
            return;
        }
        let value: serde_json::Value = match serde_json::from_slice(line) {
            Ok(value) => value,
            Err(_) => {
                self.malformed_lines += 1;
                if !self.warned_malformed {
                    self.warned_malformed = true;
                    diag!("mcp-lurk: watch mode: malformed JSON line forwarded unlogged");
                }
                return;
            }
        };
        if value.get("method").and_then(serde_json::Value::as_str) != Some("tools/call") {
            return; // non-tool messages are not logged (SPEC 4.4)
        }
        let empty = serde_json::Value::Object(Default::default());
        let params = value.get("params").unwrap_or(&empty);
        let outcome = evaluate_call(
            &config.server,
            params,
            &config.base_dir,
            &config.sensitive,
            config.policy.as_ref(),
            false,
        );
        if let Err(error) = config.log.append(&outcome.event)
            && !self.warned_log_failure
        {
            self.warned_log_failure = true;
            diag!(
                "mcp-lurk: watch mode: event log write failed ({error:#}); \
                 forwarding continues, further events may be lost"
            );
        }
    }
}

/// Plain child stdout -> stdout raw copy (passthrough/watch). The
/// sole writer to our stdout in those modes.
fn spawn_stdout_copy(child_stdout: ChildStdout) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut child_stdout = child_stdout;
        let mut output = tokio::io::stdout();
        if let Err(error) = copy(&mut child_stdout, &mut output).await {
            diag!("mcp-lurk: stdout forwarding ended: {error}");
        }
        let _ = output.flush().await;
    })
}

/// Messages to the enforce-mode stdout writer, the sole owner of
/// our stdout while enforcing.
enum StdoutMsg {
    /// A client->server request was forwarded; its response id is
    /// now pending. Synthetic deny responses queued after this wait
    /// for it, preserving response order.
    Expect(String),
    /// Bytes from the child. `ends_line` is false only for a
    /// segment of an over-long child line flushed early; synthetic
    /// responses wait for the line to complete so they can never
    /// split a child line. `response_id` is set when the segment is
    /// a complete JSON-RPC response (object with `id`, no `method`).
    ChildSegment {
        bytes: Vec<u8>,
        ends_line: bool,
        response_id: Option<String>,
    },
    /// A synthetic `-32001` deny response (complete line), to be
    /// written after responses to `after` request ids.
    Synthetic { bytes: Vec<u8>, after: Vec<String> },
    /// Child stdout reached EOF: no more child bytes will arrive,
    /// so queued synthetic responses flush unconditionally.
    ChildEof,
}

/// Canonical key for a JSON-RPC id value, for matching forwarded
/// requests to child responses.
fn id_key(id: &serde_json::Value) -> String {
    match id {
        serde_json::Value::String(text) => format!("s:{text}"),
        serde_json::Value::Number(number) => {
            if let Some(int) = number.as_i64() {
                format!("n:{int}")
            } else if let Some(uint) = number.as_u64() {
                format!("n:{uint}")
            } else if let Some(float) = number.as_f64() {
                format!("f:{}", float.to_bits())
            } else {
                format!("n:{number}")
            }
        }
        serde_json::Value::Null => "null".to_string(),
        other => format!("j:{other}"),
    }
}

/// Read child stdout, split into lines (flushing over-long partial
/// lines in segments), and hand each piece to the writer. Bytes are
/// never altered.
async fn child_stdout_reader(mut child_stdout: ChildStdout, tx: mpsc::UnboundedSender<StdoutMsg>) {
    const SEGMENT_FLUSH: usize = 1024 * 1024;
    let mut pending: Vec<u8> = Vec::new();
    let mut scanned = 0usize;
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        match child_stdout.read(&mut buffer).await {
            Ok(0) => break,
            Ok(n) => {
                pending.extend_from_slice(&buffer[..n]);
                loop {
                    match pending[scanned..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .map(|index| index + scanned)
                    {
                        Some(index) => {
                            let line: Vec<u8> = pending.drain(..=index).collect();
                            scanned = 0;
                            let response_id = response_id_of(&line);
                            if tx
                                .send(StdoutMsg::ChildSegment {
                                    bytes: line,
                                    ends_line: true,
                                    response_id,
                                })
                                .is_err()
                            {
                                return;
                            }
                        }
                        None => {
                            scanned = pending.len();
                            if pending.len() > SEGMENT_FLUSH {
                                let segment = std::mem::take(&mut pending);
                                scanned = 0;
                                if tx
                                    .send(StdoutMsg::ChildSegment {
                                        bytes: segment,
                                        ends_line: false,
                                        response_id: None,
                                    })
                                    .is_err()
                                {
                                    return;
                                }
                            }
                            break;
                        }
                    }
                }
            }
            Err(error) => {
                diag!("mcp-lurk: stdout forwarding ended: {error}");
                break;
            }
        }
    }
    if !pending.is_empty() {
        let response_id = response_id_of(&pending);
        let _ = tx.send(StdoutMsg::ChildSegment {
            bytes: pending,
            ends_line: true,
            response_id,
        });
    }
    let _ = tx.send(StdoutMsg::ChildEof);
}

/// If a child stdout line is a JSON-RPC response (object with an
/// `id` and no `method`), its id key; server->client requests and
/// notifications do not satisfy a pending client request.
fn response_id_of(line: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(line).ok()?;
    let object = value.as_object()?;
    if object.contains_key("method") {
        return None;
    }
    object.get("id").map(id_key)
}

/// Sole writer to our stdout in enforce mode. Child bytes pass
/// through in arrival order; synthetic deny responses are written
/// atomically per line, never splitting a child line, and only
/// after responses to earlier forwarded requests (so an
/// allow/deny/allow sequence answers in request order). If the
/// child dies or the channel closes, queued synthetics flush
/// rather than being lost.
async fn stdout_writer(mut rx: mpsc::UnboundedReceiver<StdoutMsg>) {
    let mut output = tokio::io::stdout();
    let mut pending: HashMap<String, usize> = HashMap::new();
    let mut queue: VecDeque<(Vec<u8>, Vec<String>)> = VecDeque::new();
    let mut mid_line = false;
    let mut child_eof = false;
    let mut warned = false;

    async fn write_bytes(output: &mut tokio::io::Stdout, bytes: &[u8], warned: &mut bool) {
        if output.write_all(bytes).await.is_err() && !*warned {
            *warned = true;
            diag!("mcp-lurk: stdout write failed; client may have disconnected");
        }
        let _ = output.flush().await;
    }

    while let Some(message) = rx.recv().await {
        match message {
            StdoutMsg::Expect(id) => {
                if !pending.contains_key(&id) && pending.len() >= MAX_TRACKED_IDS {
                    pending.clear();
                }
                *pending.entry(id).or_insert(0) += 1;
            }
            StdoutMsg::ChildSegment {
                bytes,
                ends_line,
                response_id,
            } => {
                write_bytes(&mut output, &bytes, &mut warned).await;
                mid_line = !ends_line;
                if let Some(id) = response_id
                    && let Some(count) = pending.get_mut(&id)
                {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        pending.remove(&id);
                    }
                }
            }
            StdoutMsg::Synthetic { bytes, after } => queue.push_back((bytes, after)),
            StdoutMsg::ChildEof => child_eof = true,
        }
        // Flush queued synthetics whose turn has come.
        loop {
            let ready = match queue.front() {
                None => false,
                Some((_, after)) => {
                    child_eof
                        || queue.len() > MAX_TRACKED_IDS
                        || (!mid_line && after.iter().all(|id| !pending.contains_key(id)))
                }
            };
            if !ready {
                break;
            }
            if mid_line {
                // Child EOF left a partial line; terminate it so the
                // synthetic response starts on its own line.
                write_bytes(&mut output, b"\n", &mut warned).await;
                mid_line = false;
            }
            if let Some((bytes, _)) = queue.pop_front() {
                write_bytes(&mut output, &bytes, &mut warned).await;
            }
        }
    }
    // Channel closed (stdin gate and child reader both done):
    // flush whatever synthetic responses remain.
    if mid_line && !queue.is_empty() {
        write_bytes(&mut output, b"\n", &mut warned).await;
    }
    while let Some((bytes, _)) = queue.pop_front() {
        write_bytes(&mut output, &bytes, &mut warned).await;
    }
    let _ = output.flush().await;
}

/// Enforce-mode stdin gate: each complete line is judged before
/// forwarding. Allowed lines are forwarded byte-for-byte; denied
/// `tools/call`s are answered synthetically (or dropped when they
/// are notifications); malformed lines fail closed and are dropped
/// with a once-plus-summary stderr warning. The connection stays
/// alive for subsequent lines either way.
async fn enforce_gate(
    input: &mut tokio::io::Stdin,
    child_stdin: &mut ChildStdin,
    config: EnforceConfig,
    tx: mpsc::UnboundedSender<StdoutMsg>,
) {
    let mut gate = Gate {
        config,
        tx,
        forwarded_ids: Vec::new(),
        malformed_lines: 0,
        oversized_lines: 0,
        warned_malformed: false,
        warned_oversized: false,
        warned_log_failure: false,
    };
    let mut pending: Vec<u8> = Vec::new();
    // Bytes of `pending` already known to contain no newline.
    let mut scanned = 0usize;
    let mut discarding_oversized = false;
    let mut buffer = vec![0u8; 64 * 1024];
    'read: loop {
        match input.read(&mut buffer).await {
            Ok(0) => break,
            Ok(n) => {
                pending.extend_from_slice(&buffer[..n]);
                loop {
                    if discarding_oversized {
                        match pending.iter().position(|&b| b == b'\n') {
                            Some(index) => {
                                pending.drain(..=index);
                                scanned = 0;
                                discarding_oversized = false;
                            }
                            None => {
                                pending.clear();
                                scanned = 0;
                                break;
                            }
                        }
                        continue;
                    }
                    match pending[scanned..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .map(|index| index + scanned)
                    {
                        Some(index) => {
                            let line: Vec<u8> = pending.drain(..=index).collect();
                            scanned = 0;
                            if !gate.process_line(&line, child_stdin).await {
                                break 'read;
                            }
                        }
                        None => {
                            scanned = pending.len();
                            if pending.len() > MAX_INSPECT_LINE {
                                pending.clear();
                                scanned = 0;
                                discarding_oversized = true;
                                gate.note_oversized();
                            }
                            break;
                        }
                    }
                }
            }
            Err(error) => {
                diag!("mcp-lurk: stdin forwarding ended: {error}");
                break;
            }
        }
    }
    if !discarding_oversized && !pending.is_empty() {
        // Final line without a newline is judged like any other.
        gate.process_line(&pending, child_stdin).await;
    }
    gate.summarize();
}

struct Gate {
    config: EnforceConfig,
    tx: mpsc::UnboundedSender<StdoutMsg>,
    /// Request ids forwarded since the last synthetic response;
    /// the next synthetic waits for these (see `stdout_writer`).
    forwarded_ids: Vec<String>,
    malformed_lines: usize,
    oversized_lines: usize,
    warned_malformed: bool,
    warned_oversized: bool,
    warned_log_failure: bool,
}

impl Gate {
    /// Judge one raw line (with its trailing newline if it had
    /// one). Returns false when forwarding to the child has failed
    /// and the gate should stop.
    async fn process_line(&mut self, raw: &[u8], child_stdin: &mut ChildStdin) -> bool {
        if raw.len() > MAX_INSPECT_LINE {
            self.note_oversized();
            return true;
        }
        let content = raw.strip_suffix(b"\n").unwrap_or(raw);
        let content = content.strip_suffix(b"\r").unwrap_or(content);
        if content.iter().all(|b| b.is_ascii_whitespace()) {
            // Blank framing line: no semantics any server can act
            // on; forward untouched.
            return self.forward(raw, None, child_stdin).await;
        }
        let value: serde_json::Value = match serde_json::from_slice(content) {
            Ok(value) => value,
            Err(_) => {
                self.note_malformed();
                return true;
            }
        };
        if has_duplicate_keys(content) {
            // Another parser might honour the first key where
            // serde_json honours the last; that differential is a
            // bypass, so the line fails closed.
            self.note_malformed();
            return true;
        }
        let Some(object) = value.as_object() else {
            // Batch arrays and scalar lines are not valid MCP
            // messages; fail closed.
            self.note_malformed();
            return true;
        };
        let method = match object.get("method") {
            None => None,
            Some(serde_json::Value::String(method)) => Some(method.as_str()),
            Some(_) => {
                self.note_malformed();
                return true;
            }
        };
        let id = object.get("id").cloned();
        match method {
            Some("tools/call") => {
                let empty = serde_json::Value::Object(Default::default());
                let params = object.get("params").unwrap_or(&empty);
                let outcome = evaluate_call(
                    &self.config.server,
                    params,
                    &self.config.base_dir,
                    self.config.policy.sensitive(),
                    Some(&self.config.policy),
                    true,
                );
                if let Err(error) = self.config.log.append(&outcome.event)
                    && !self.warned_log_failure
                {
                    self.warned_log_failure = true;
                    diag!(
                        "mcp-lurk: enforce mode: event log write failed \
                         ({error:#}); enforcement continues, further \
                         events may be lost"
                    );
                }
                if outcome.allowed {
                    self.forward(raw, id.as_ref(), child_stdin).await
                } else {
                    if let Some(id) = id {
                        let response = synthetic_deny(
                            &id,
                            &outcome.tool,
                            &outcome.reason,
                            outcome.matched_rule.as_deref(),
                        );
                        let after = std::mem::take(&mut self.forwarded_ids);
                        let _ = self.tx.send(StdoutMsg::Synthetic {
                            bytes: response,
                            after,
                        });
                    }
                    // Denied notification: dropped silently, but the
                    // event above already recorded it.
                    true
                }
            }
            Some(_) => self.forward(raw, id.as_ref(), child_stdin).await,
            None => {
                if id.is_some() {
                    // Client response to a server->client request.
                    self.forward(raw, None, child_stdin).await
                } else {
                    self.note_malformed();
                    true
                }
            }
        }
    }

    async fn forward(
        &mut self,
        raw: &[u8],
        request_id: Option<&serde_json::Value>,
        child_stdin: &mut ChildStdin,
    ) -> bool {
        if let Some(id) = request_id {
            let key = id_key(id);
            let _ = self.tx.send(StdoutMsg::Expect(key.clone()));
            track_forwarded_id(&mut self.forwarded_ids, key);
        }
        if let Err(error) = child_stdin.write_all(raw).await {
            diag!("mcp-lurk: stdin forwarding ended: {error}");
            return false;
        }
        let _ = child_stdin.flush().await;
        true
    }

    fn note_malformed(&mut self) {
        self.malformed_lines += 1;
        if !self.warned_malformed {
            self.warned_malformed = true;
            diag!(
                "mcp-lurk: enforce mode: malformed JSON-RPC line dropped \
                 (fail-closed, not forwarded)"
            );
        }
    }

    fn note_oversized(&mut self) {
        self.oversized_lines += 1;
        if !self.warned_oversized {
            self.warned_oversized = true;
            diag!(
                "mcp-lurk: enforce mode: line over {} MiB dropped \
                 (fail-closed, not forwarded)",
                MAX_INSPECT_LINE / (1024 * 1024)
            );
        }
    }

    fn summarize(&self) {
        if self.malformed_lines > 1 {
            diag!(
                "mcp-lurk: enforce mode: {} malformed lines dropped",
                self.malformed_lines
            );
        }
        if self.oversized_lines > 1 {
            diag!(
                "mcp-lurk: enforce mode: {} oversized lines dropped",
                self.oversized_lines
            );
        }
    }
}

/// Synthetic JSON-RPC deny error (`-32001`), preserving the request
/// id exactly. The message names the tool and the evaluation
/// reason (rule/path/argument name); argument values are never
/// echoed, so no secret can leak through it.
fn synthetic_deny(
    id: &serde_json::Value,
    tool: &str,
    reason: &str,
    matched_rule: Option<&str>,
) -> Vec<u8> {
    let tool = if tool.is_empty() { "<missing>" } else { tool };
    let rule_suffix = match matched_rule {
        Some(rule) if rule != reason => format!(" ({rule})"),
        _ => String::new(),
    };
    let value = serde_json::json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": -32001,
            "message": format!("mcp-lurk: denied tools/call {tool}: {reason}{rule_suffix}"),
        },
    });
    let mut bytes = value.to_string().into_bytes();
    bytes.push(b'\n');
    bytes
}

/// Whether a JSON text contains duplicate keys in any object.
/// serde_json keeps the last value; another MCP server parser
/// might keep the first, so duplicates are a parser differential
/// enforce mode must not forward.
fn has_duplicate_keys(line: &[u8]) -> bool {
    serde_json::from_slice::<StrictValue>(line).is_err()
}

/// A JSON value that rejects duplicate object keys at any depth.
struct StrictValue;

impl<'de> serde::Deserialize<'de> for StrictValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct StrictVisitor;

        impl<'de> serde::de::Visitor<'de> for StrictVisitor {
            type Value = StrictValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("any JSON value without duplicate object keys")
            }

            fn visit_bool<E>(self, _value: bool) -> Result<StrictValue, E> {
                Ok(StrictValue)
            }

            fn visit_i64<E>(self, _value: i64) -> Result<StrictValue, E> {
                Ok(StrictValue)
            }

            fn visit_u64<E>(self, _value: u64) -> Result<StrictValue, E> {
                Ok(StrictValue)
            }

            fn visit_f64<E>(self, _value: f64) -> Result<StrictValue, E> {
                Ok(StrictValue)
            }

            fn visit_str<E>(self, _value: &str) -> Result<StrictValue, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictValue)
            }

            fn visit_string<E>(self, _value: String) -> Result<StrictValue, E> {
                Ok(StrictValue)
            }

            fn visit_unit<E>(self) -> Result<StrictValue, E> {
                Ok(StrictValue)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<StrictValue, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                while seq.next_element::<StrictValue>()?.is_some() {}
                Ok(StrictValue)
            }

            fn visit_map<A>(self, mut map: A) -> Result<StrictValue, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut seen: HashSet<String> = HashSet::new();
                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(serde::de::Error::custom(format!(
                            "duplicate object key `{key}`"
                        )));
                    }
                    let _ = map.next_value::<StrictValue>()?;
                }
                Ok(StrictValue)
            }
        }

        deserializer.deserialize_any(StrictVisitor)
    }
}

/// Wait briefly for a forwarding task to finish draining, then abort
/// it. Used after the child has exited, when its pipes should EOF.
async fn drain(task: &mut JoinHandle<()>) {
    // The main select may already have polled this handle to
    // completion while choosing another event; polling it again
    // would panic ("JoinHandle polled after completion").
    if task.is_finished() {
        return;
    }
    if tokio::time::timeout(DRAIN_GRACE, &mut *task).await.is_err() {
        task.abort();
    }
}

/// Terminate the child without leaving a zombie: the caller has
/// already closed (or is about to close) child stdin, so give it a
/// grace period to exit on EOF, then kill and reap it.
async fn terminate_child(child: &mut Child) {
    match tokio::time::timeout(SIGNAL_GRACE, child.wait()).await {
        Ok(_) => {}
        Err(_) => {
            let _ = child.start_kill();
            let _ = child.wait().await;
        }
    }
}

/// Map a child exit status to the proxy's exit code: the child's own
/// code when it exited normally, `128 + signal` when a signal killed
/// it (Unix), otherwise 1.
fn exit_code_from_status(status: ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    1
}

/// SIGINT/SIGTERM watcher. Registered before the child spawns.
struct SignalWatcher {
    #[cfg(unix)]
    sigint: tokio::signal::unix::Signal,
    #[cfg(unix)]
    sigterm: tokio::signal::unix::Signal,
    #[cfg(windows)]
    ctrl_c: tokio::signal::windows::CtrlC,
}

impl SignalWatcher {
    fn new() -> Result<Self> {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            Ok(Self {
                sigint: signal(SignalKind::interrupt())
                    .context("failed to register SIGINT handler")?,
                sigterm: signal(SignalKind::terminate())
                    .context("failed to register SIGTERM handler")?,
            })
        }
        #[cfg(windows)]
        {
            // Stored listener, registered before spawn like the
            // Unix handlers: a fresh `ctrl_c()` future per recv
            // would leave windows with no handler registered
            // between selects.
            Ok(Self {
                ctrl_c: tokio::signal::windows::ctrl_c()
                    .context("failed to register Ctrl-C handler")?,
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            Ok(Self {})
        }
    }

    /// Wait for the next termination signal; returns its number
    /// (2 for SIGINT, 15 for SIGTERM).
    async fn recv(&mut self) -> i32 {
        #[cfg(unix)]
        {
            tokio::select! {
                _ = self.sigint.recv() => 2,
                _ = self.sigterm.recv() => 15,
            }
        }
        #[cfg(windows)]
        {
            // Windows has no SIGTERM; Ctrl-C is the termination
            // signal, reported as SIGINT (exit 130).
            let _ = self.ctrl_c.recv().await;
            2
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = tokio::signal::ctrl_c().await;
            2
        }
    }
}

/// Record a forwarded request id for synthetic-response ordering,
/// bounded by [`MAX_TRACKED_IDS`]: at the bound the oldest ids
/// are forgotten (a deny response may then jump ahead of a very
/// old still-pending response, but memory stays bounded).
fn track_forwarded_id(ids: &mut Vec<String>, key: String) {
    if ids.len() >= MAX_TRACKED_IDS {
        ids.clear();
    }
    ids.push(key);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwarded_id_tracking_is_bounded() {
        let mut ids = Vec::new();
        for n in 0..(MAX_TRACKED_IDS + 5) {
            track_forwarded_id(&mut ids, format!("n:{n}"));
        }
        assert!(ids.len() <= MAX_TRACKED_IDS);
        assert_eq!(ids.last().map(String::as_str), Some("n:1028"));
    }

    #[test]
    fn id_key_distinguishes_types() {
        assert_ne!(
            id_key(&serde_json::json!(1)),
            id_key(&serde_json::json!("1"))
        );
        assert_eq!(id_key(&serde_json::Value::Null), "null");
    }
}
