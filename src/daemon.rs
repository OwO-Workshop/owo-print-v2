// SPDX-License-Identifier: Apache-2.0

//! Outbound-only `AF_UNIX` `owod` v2 control-plane daemon session (`u32 BE` length-prefixed JSON):
//! `hello` -> `service.register` -> `state.publish` -> reactive `state.publish` + `service.call`
//! loop, with exponential-backoff reconnection and graceful `SIGTERM`/`SIGINT` shutdown.

use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::watch;

use crate::core::domain::PrinterTelemetry;
use crate::service::{
    PRINT_SERVICE_ID, PRINT_STATUS_STATE_KEY, PrintService, print_ability_manifest,
};

/// `owo-ctl` v2 protocol identifier.
pub const OWO_CTL_PROTOCOL: &str = "owo-ctl";

/// `owo-ctl` v2 wire protocol version.
pub const OWO_CTL_VERSION: &str = "2.0.0";

/// Canonical `owo-ctl` peer role for product daemons.
pub const OWO_CTL_ROLE: &str = "product";

/// Negotiated `hello.features` advertised by `owo-printd`.
pub const OWO_CTL_FEATURES: [&str; 1] = ["scm_rights"];

/// Canonical `hello` and `service.register` capabilities advertised by `owo-printd`.
pub const OWO_CTL_CAPABILITIES: [&str; 3] = ["commands", "events.emit", "state.publish"];

/// Canonical `owo-ctl` `ErrorCode` wire string for unknown methods.
pub const ERROR_CODE_METHOD_NOT_FOUND: &str = "METHOD_NOT_FOUND";

/// Maximum control-plane frame payload size (`256 KiB`).
pub const MAX_FRAME_BYTES: usize = 262_144;

/// Maximum `ErrorObject.message` byte length enforced by `owo-ctl`.
pub const MAX_ERROR_MESSAGE_BYTES: usize = 1_024;

/// Environment variable overriding the `owod` Unix socket path.
pub const ENV_OWO_CTL_SOCK: &str = "OWO_CTL_SOCK";

/// Minimum clamped `hub.draining` reconnect delay (`50 ms`).
const MIN_DRAIN_RECONNECT_MS: u64 = 50;

/// Maximum clamped `hub.draining` reconnect delay (`10 s`).
const MAX_DRAIN_RECONNECT_MS: u64 = 10_000;

/// Default `hub.draining` reconnect delay (`250 ms`).
const DEFAULT_DRAIN_RECONNECT_MS: u64 = 250;

static INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);
static SHUTDOWN_PIPE_WR_FD: AtomicI32 = AtomicI32::new(-1);
static SHUTDOWN_SIGNALLED: AtomicBool = AtomicBool::new(false);

/// Errors returned by the `owod` daemon transport and session loop.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
}

/// Exponential-backoff configuration for `owod` socket reconnection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectConfig {
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
}

impl Default for ReconnectConfig {
    fn default() -> Self {
        Self {
            initial_backoff: Duration::from_millis(250),
            max_backoff: Duration::from_secs(10),
        }
    }
}

/// Computes the next exponential backoff duration, clamped at `max_backoff`.
#[must_use]
pub fn next_backoff(current: Duration, max_backoff: Duration) -> Duration {
    let floor = if current.is_zero() {
        Duration::from_millis(1)
    } else {
        current
    };
    let cap = max_backoff.max(floor);
    floor.saturating_mul(2).min(cap)
}

/// Resolves the `owod.sock` path: `--socket` flag -> `$OWO_CTL_SOCK` -> `${OWO_HOME}/global/run/owod.sock` -> `~/.owo/global/run/owod.sock`.
#[must_use]
pub fn resolve_socket_path(cli_socket: Option<&Path>) -> PathBuf {
    if let Some(p) = cli_socket {
        return p.to_path_buf();
    }
    if let Some(env_sock) = std::env::var_os(ENV_OWO_CTL_SOCK).filter(|v| !v.is_empty()) {
        return PathBuf::from(env_sock);
    }
    if let Some(owo_home) = std::env::var_os("OWO_HOME").filter(|v| !v.is_empty()) {
        return PathBuf::from(owo_home).join("global/run/owod.sock");
    }
    let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("/tmp"), PathBuf::from);
    home.join(".owo/global/run/owod.sock")
}

/// Builds a canonical `owo-ctl` v2 `hello` request params object.
#[must_use]
pub fn build_hello_params(pid: u32, version: &str, instance_id: &str) -> Value {
    json!({
        "protocol": OWO_CTL_PROTOCOL,
        "protocol_version": OWO_CTL_VERSION,
        "min_protocol_version": OWO_CTL_VERSION,
        "max_frame_bytes": MAX_FRAME_BYTES,
        "role": OWO_CTL_ROLE,
        "client": {
            "service_id": PRINT_SERVICE_ID,
            "version": version,
            "pid": pid,
            "instance_id": instance_id,
        },
        "features": OWO_CTL_FEATURES,
        "capabilities": OWO_CTL_CAPABILITIES,
    })
}

/// Builds a canonical `owo-ctl` v2 `service.register` request params object.
#[must_use]
pub fn build_register_params(pid: u32, version: &str) -> Value {
    json!({
        "service_id": PRINT_SERVICE_ID,
        "version": version,
        "pid": pid,
        "capabilities": OWO_CTL_CAPABILITIES,
        "abilities": print_ability_manifest(),
    })
}

fn generate_instance_id(pid: u32) -> String {
    let seq = INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    format!("{PRINT_SERVICE_ID}-{pid}-{ts_ms:x}-{seq}")
}

fn truncate_error_message(msg: &str) -> &str {
    if msg.is_empty() {
        return "error";
    }
    if msg.len() <= MAX_ERROR_MESSAGE_BYTES {
        return msg;
    }
    let mut end = MAX_ERROR_MESSAGE_BYTES;
    while end > 0 && !msg.is_char_boundary(end) {
        end -= 1;
    }
    if end == 0 { "error" } else { &msg[..end] }
}

async fn write_json_frame_to<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
) -> Result<(), DaemonError> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
        return Err(DaemonError::Protocol(format!(
            "outbound frame size {} outside 1..={MAX_FRAME_BYTES}",
            bytes.len()
        )));
    }
    let len = u32::try_from(bytes.len())
        .map_err(|_| DaemonError::Protocol("frame length overflows u32".to_owned()))?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Writes a single `u32 BE` length-prefixed JSON frame.
pub async fn write_json_frame(stream: &mut UnixStream, value: &Value) -> Result<(), DaemonError> {
    write_json_frame_to(stream, value).await
}

/// Reads a single `u32 BE` length-prefixed JSON frame, returning `Ok(None)` on clean EOF.
pub async fn read_json_frame(stream: &mut UnixStream) -> Result<Option<Value>, DaemonError> {
    let mut header = [0u8; 4];
    match stream.read_exact(&mut header).await {
        Ok(_) => {}
        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(DaemonError::Io(err)),
    }
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME_BYTES {
        return Err(DaemonError::Protocol(format!(
            "inbound frame size {len} outside 1..={MAX_FRAME_BYTES}"
        )));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    let val: Value = serde_json::from_slice(&buf)?;
    Ok(Some(val))
}

/// Cancel-safe incremental `u32 BE` JSON frame reader for `tokio::select!`.
struct FrameReader {
    buf: Vec<u8>,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            buf: Vec::with_capacity(4_096),
        }
    }

    fn try_decode(&mut self) -> Result<Option<Value>, DaemonError> {
        if self.buf.len() < 4 {
            return Ok(None);
        }
        let header = [self.buf[0], self.buf[1], self.buf[2], self.buf[3]];
        let len = u32::from_be_bytes(header) as usize;
        if len == 0 || len > MAX_FRAME_BYTES {
            return Err(DaemonError::Protocol(format!(
                "inbound frame size {len} outside 1..={MAX_FRAME_BYTES}"
            )));
        }
        let total = 4usize
            .checked_add(len)
            .ok_or_else(|| DaemonError::Protocol("inbound frame length overflow".to_owned()))?;
        if self.buf.len() < total {
            return Ok(None);
        }
        let val: Value = serde_json::from_slice(&self.buf[4..total])?;
        self.buf.drain(..total);
        Ok(Some(val))
    }

    async fn next_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Value>, DaemonError> {
        loop {
            if let Some(frame) = self.try_decode()? {
                return Ok(Some(frame));
            }
            let mut chunk = [0u8; 4_096];
            let n = reader.read(&mut chunk).await?;
            if n == 0 {
                if self.buf.is_empty() {
                    return Ok(None);
                }
                return Err(DaemonError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated JSON frame at EOF",
                )));
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

async fn send_request_expect_ok<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    frame_reader: &mut FrameReader,
    reader: &mut R,
    writer: &mut W,
    id: u64,
    method: &str,
    params: Value,
) -> Result<Value, DaemonError> {
    let req = json!({
        "type": "req",
        "id": id,
        "method": method,
        "params": params,
    });
    write_json_frame_to(writer, &req).await?;
    loop {
        let resp = frame_reader
            .next_frame(reader)
            .await?
            .ok_or_else(|| DaemonError::Protocol(format!("EOF waiting for '{method}' response")))?;
        match resp.get("type").and_then(Value::as_str) {
            Some("ping") => {
                let ts_ms = resp.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
                write_json_frame_to(writer, &json!({ "type": "pong", "ts_ms": ts_ms })).await?;
            }
            Some("notify") => {}
            Some("res") if resp.get("id").and_then(Value::as_u64) == Some(id) => {
                let ok = resp.get("ok").and_then(Value::as_bool).unwrap_or(false);
                if !ok {
                    return Err(DaemonError::Protocol(format!(
                        "'{method}' rejected by owod: {resp}"
                    )));
                }
                return Ok(resp);
            }
            _ => {
                return Err(DaemonError::Protocol(format!(
                    "unexpected frame waiting for '{method}' (id={id}): {resp}"
                )));
            }
        }
    }
}

async fn wait_telemetry_change(
    rx: Option<&mut watch::Receiver<Option<PrinterTelemetry>>>,
) -> Result<(), ()> {
    match rx {
        Some(receiver) => receiver.changed().await.map_err(|_| ()),
        None => std::future::pending().await,
    }
}

enum SessionOutcome {
    Shutdown,
    Disconnected,
    Draining { reconnect_after: Duration },
}

async fn run_daemon_session_inner(
    mut stream: UnixStream,
    service: &Arc<PrintService>,
    shutdown: &mut watch::Receiver<bool>,
    handshaken: &mut bool,
) -> Result<SessionOutcome, DaemonError> {
    if *shutdown.borrow() {
        return Ok(SessionOutcome::Shutdown);
    }

    let pid = std::process::id();
    let version = env!("CARGO_PKG_VERSION");
    let instance_id = generate_instance_id(pid);
    let (mut reader, mut writer) = stream.split();
    let mut frame_reader = FrameReader::new();

    // 1. Frame #1: hello
    send_request_expect_ok(
        &mut frame_reader,
        &mut reader,
        &mut writer,
        1,
        "hello",
        build_hello_params(pid, version, &instance_id),
    )
    .await?;

    // 2. Frame #2: service.register with lean 13-tool AbilityManifest
    send_request_expect_ok(
        &mut frame_reader,
        &mut reader,
        &mut writer,
        2,
        "service.register",
        build_register_params(pid, version),
    )
    .await?;

    // 3. Frame #3: state.publish initial print.status (mark watch seen first to avoid duplicate publish)
    let mut telem_rx = service.default_telemetry_receiver();
    if let Some(ref mut rx) = telem_rx {
        let _ = rx.borrow_and_update();
    }
    let mut last_published = service.current_status_payload();
    send_request_expect_ok(
        &mut frame_reader,
        &mut reader,
        &mut writer,
        3,
        "state.publish",
        json!({
            "service_id": PRINT_SERVICE_ID,
            "key": PRINT_STATUS_STATE_KEY,
            "payload": last_published,
        }),
    )
    .await?;
    *handshaken = true;

    // 4. Reactive state.publish + service.call dispatch loop
    loop {
        tokio::select! {
            biased;
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    let _ = writer.shutdown().await;
                    return Ok(SessionOutcome::Shutdown);
                }
            }
            telem_res = wait_telemetry_change(telem_rx.as_mut()) => {
                match telem_res {
                    Ok(()) => {
                        let next_payload = service.current_status_payload();
                        if next_payload != last_published {
                            write_json_frame_to(
                                &mut writer,
                                &json!({
                                    "type": "notify",
                                    "method": "state.publish",
                                    "params": {
                                        "service_id": PRINT_SERVICE_ID,
                                        "key": PRINT_STATUS_STATE_KEY,
                                        "payload": next_payload,
                                    },
                                }),
                            )
                            .await?;
                            last_published = next_payload;
                        }
                    }
                    Err(()) => {
                        telem_rx = None;
                    }
                }
            }
            frame_res = frame_reader.next_frame(&mut reader) => {
                let Some(frame) = frame_res? else {
                    return Ok(SessionOutcome::Disconnected);
                };
                let frame_type = frame.get("type").and_then(Value::as_str).unwrap_or("");
                match frame_type {
                    "ping" => {
                        let ts_ms = frame.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
                        write_json_frame_to(
                            &mut writer,
                            &json!({ "type": "pong", "ts_ms": ts_ms }),
                        )
                        .await?;
                    }
                    "notify" => {
                        let method = frame.get("method").and_then(Value::as_str).unwrap_or("");
                        if method == "hub.draining" {
                            let ms = frame
                                .get("params")
                                .and_then(|p| p.get("reconnect_after_ms"))
                                .and_then(Value::as_u64)
                                .unwrap_or(DEFAULT_DRAIN_RECONNECT_MS)
                                .clamp(MIN_DRAIN_RECONNECT_MS, MAX_DRAIN_RECONNECT_MS);
                            return Ok(SessionOutcome::Draining {
                                reconnect_after: Duration::from_millis(ms),
                            });
                        }
                    }
                    "req" => {
                        let id = frame.get("id").and_then(Value::as_u64).unwrap_or(0);
                        let method = frame.get("method").and_then(Value::as_str).unwrap_or("");
                        let params = frame
                            .get("params")
                            .and_then(Value::as_object)
                            .cloned()
                            .unwrap_or_default();

                        if method == "service.call" {
                            let action = params
                                .get("action")
                                .and_then(Value::as_str)
                                .unwrap_or("");
                            let arguments = params
                                .get("arguments")
                                .and_then(Value::as_object)
                                .cloned()
                                .unwrap_or_else(Map::new);

                            match service.handle_call(action, &arguments).await {
                                Ok(result) => {
                                    write_json_frame_to(
                                        &mut writer,
                                        &json!({
                                            "type": "res",
                                            "id": id,
                                            "ok": true,
                                            "result": result,
                                        }),
                                    )
                                    .await?;
                                }
                                Err(err) => {
                                    let msg = err.to_string();
                                    write_json_frame_to(
                                        &mut writer,
                                        &json!({
                                            "type": "res",
                                            "id": id,
                                            "ok": false,
                                            "error": {
                                                "code": err.code(),
                                                "message": truncate_error_message(&msg),
                                            },
                                        }),
                                    )
                                    .await?;
                                }
                            }
                        } else {
                            let msg = format!("unsupported inbound method '{method}'");
                            write_json_frame_to(
                                &mut writer,
                                &json!({
                                    "type": "res",
                                    "id": id,
                                    "ok": false,
                                    "error": {
                                        "code": ERROR_CODE_METHOD_NOT_FOUND,
                                        "message": truncate_error_message(&msg),
                                    },
                                }),
                            )
                            .await?;
                        }
                    }
                    _ => {}
                }
            }
        }
    }
}

/// Runs a single `owod` v2 session until EOF or error.
pub async fn run_daemon_session(
    stream: UnixStream,
    service: Arc<PrintService>,
) -> Result<(), DaemonError> {
    let (_tx, mut shutdown_rx) = watch::channel(false);
    let mut handshaken = false;
    let _ = run_daemon_session_inner(stream, &service, &mut shutdown_rx, &mut handshaken).await?;
    Ok(())
}

/// Runs a single `owod` v2 session until EOF, error, or graceful `shutdown` signal.
pub async fn run_daemon_session_with_shutdown(
    stream: UnixStream,
    service: Arc<PrintService>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    let mut handshaken = false;
    let _ = run_daemon_session_inner(stream, &service, &mut shutdown, &mut handshaken).await?;
    Ok(())
}

async fn sleep_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        biased;
        changed = shutdown.changed() => changed.is_err() || *shutdown.borrow(),
        () = tokio::time::sleep(delay) => false,
    }
}

/// Connects outbound-only to `socket_path` with exponential-backoff reconnection until `shutdown` fires.
pub async fn connect_and_run_with_shutdown(
    socket_path: &Path,
    service: Arc<PrintService>,
    config: ReconnectConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    let mut backoff = config.initial_backoff;

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }

        let stream = match UnixStream::connect(socket_path).await {
            Ok(stream) => stream,
            Err(err) => {
                eprintln!(
                    "owo-printd: connect to {} failed ({err}); retrying in {}ms",
                    socket_path.display(),
                    backoff.as_millis()
                );
                if sleep_or_shutdown(backoff, &mut shutdown).await {
                    return Ok(());
                }
                backoff = next_backoff(backoff, config.max_backoff);
                continue;
            }
        };

        let mut handshaken = false;
        match run_daemon_session_inner(stream, &service, &mut shutdown, &mut handshaken).await {
            Ok(SessionOutcome::Shutdown) => return Ok(()),
            Ok(SessionOutcome::Draining { reconnect_after }) => {
                backoff = config.initial_backoff;
                if sleep_or_shutdown(reconnect_after, &mut shutdown).await {
                    return Ok(());
                }
            }
            Ok(SessionOutcome::Disconnected) => {
                if handshaken {
                    backoff = config.initial_backoff;
                }
                if sleep_or_shutdown(backoff, &mut shutdown).await {
                    return Ok(());
                }
                backoff = next_backoff(backoff, config.max_backoff);
            }
            Err(err) => {
                if handshaken {
                    backoff = config.initial_backoff;
                }
                eprintln!(
                    "owo-printd: owod session ended ({err}); reconnecting in {}ms",
                    backoff.as_millis()
                );
                if sleep_or_shutdown(backoff, &mut shutdown).await {
                    return Ok(());
                }
                backoff = next_backoff(backoff, config.max_backoff);
            }
        }
    }
}

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_SIGNALLED.store(true, Ordering::SeqCst);
    let fd = SHUTDOWN_PIPE_WR_FD.load(Ordering::Acquire);
    if fd >= 0 {
        let byte = [1u8];
        // SAFETY: `libc::write` is POSIX async-signal-safe; `fd` is an open non-blocking
        // local socket write end kept alive by `ShutdownSignalGuard`.
        unsafe {
            let _ = libc::write(fd, byte.as_ptr().cast(), 1);
        }
    }
}

struct ShutdownSignalGuard {
    _write_end: std::os::unix::net::UnixStream,
    watcher_task: tokio::task::JoinHandle<()>,
}

impl Drop for ShutdownSignalGuard {
    fn drop(&mut self) {
        SHUTDOWN_PIPE_WR_FD.store(-1, Ordering::SeqCst);
        self.watcher_task.abort();
    }
}

fn install_shutdown_signal_watcher() -> io::Result<(ShutdownSignalGuard, watch::Receiver<bool>)> {
    let (read_std, write_std) = std::os::unix::net::UnixStream::pair()?;
    read_std.set_nonblocking(true)?;
    write_std.set_nonblocking(true)?;

    SHUTDOWN_PIPE_WR_FD.store(write_std.as_raw_fd(), Ordering::Release);

    // SAFETY: `handle_shutdown_signal` is an `extern "C"` function that performs only
    // async-signal-safe atomic stores and a non-blocking `libc::write`.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&raw mut sa.sa_mask);
        if libc::sigaction(libc::SIGTERM, &raw const sa, std::ptr::null_mut()) != 0 {
            SHUTDOWN_PIPE_WR_FD.store(-1, Ordering::SeqCst);
            return Err(io::Error::last_os_error());
        }
        if libc::sigaction(libc::SIGINT, &raw const sa, std::ptr::null_mut()) != 0 {
            SHUTDOWN_PIPE_WR_FD.store(-1, Ordering::SeqCst);
            return Err(io::Error::last_os_error());
        }
    }

    let already_signalled = SHUTDOWN_SIGNALLED.load(Ordering::SeqCst);
    let (shutdown_tx, shutdown_rx) = watch::channel(already_signalled);

    let mut read_async = UnixStream::from_std(read_std)?;
    let watcher_task = tokio::spawn(async move {
        let mut buf = [0u8; 16];
        let _ = read_async.read(&mut buf).await;
        let _ = shutdown_tx.send(true);
    });

    Ok((
        ShutdownSignalGuard {
            _write_end: write_std,
            watcher_task,
        },
        shutdown_rx,
    ))
}

/// Connects outbound-only to `socket_path` over `AF_UNIX`, reconnects with exponential backoff,
/// and exits cleanly on `SIGTERM` or `SIGINT`.
pub async fn connect_and_run(
    socket_path: &Path,
    service: Arc<PrintService>,
) -> Result<(), DaemonError> {
    let (_guard, shutdown_rx) = install_shutdown_signal_watcher()?;
    connect_and_run_with_shutdown(socket_path, service, ReconnectConfig::default(), shutdown_rx)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ModelLibrary;

    #[test]
    fn hello_params_conform_to_owod_v2_contract() {
        let params = build_hello_params(4242, "2.0.0", "print-4242-1");
        assert_eq!(params["protocol"], json!("owo-ctl"));
        assert_eq!(params["protocol_version"], json!("2.0.0"));
        assert_eq!(params["min_protocol_version"], json!("2.0.0"));
        assert_eq!(params["max_frame_bytes"], json!(MAX_FRAME_BYTES));
        assert_eq!(params["role"], json!("product"));
        assert_eq!(params["client"]["service_id"], json!(PRINT_SERVICE_ID));
        assert_eq!(params["client"]["version"], json!("2.0.0"));
        assert_eq!(params["client"]["pid"], json!(4242));
        assert_eq!(params["client"]["instance_id"], json!("print-4242-1"));
        assert!(params["client"].get("name").is_none());
        assert_eq!(params["features"], json!(["scm_rights"]));
        assert_eq!(
            params["capabilities"],
            json!(["commands", "events.emit", "state.publish"])
        );
    }

    #[test]
    fn register_params_conform_to_owod_v2_contract() {
        let params = build_register_params(4242, "2.0.0");
        assert_eq!(params["service_id"], json!(PRINT_SERVICE_ID));
        assert_eq!(params["version"], json!("2.0.0"));
        assert_eq!(params["pid"], json!(4242));
        assert_eq!(
            params["capabilities"],
            json!(["commands", "events.emit", "state.publish"])
        );
        assert_eq!(params["abilities"]["surfaces"][0]["surface"], json!("print"));
        assert_eq!(params["abilities"]["surfaces"][0]["path"], json!("view"));
    }

    #[test]
    fn backoff_doubles_and_caps_at_max() {
        let max = Duration::from_secs(10);
        let b1 = next_backoff(Duration::from_millis(250), max);
        let b2 = next_backoff(b1, max);
        let b3 = next_backoff(Duration::from_secs(8), max);
        assert_eq!(b1, Duration::from_millis(500));
        assert_eq!(b2, Duration::from_secs(1));
        assert_eq!(b3, Duration::from_secs(10));
    }

    #[test]
    fn truncate_error_message_bounds_utf8_safely() {
        assert_eq!(truncate_error_message(""), "error");
        let long = "é".repeat(600); // 1200 bytes
        let truncated = truncate_error_message(&long);
        assert!(truncated.len() <= MAX_ERROR_MESSAGE_BYTES);
        assert!(truncated.is_char_boundary(truncated.len()));
    }

    #[tokio::test]
    async fn connect_and_run_with_shutdown_exits_cleanly_during_backoff()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("owo-printd-backoff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        let missing_sock = dir.join("missing-owod.sock");
        let models = ModelLibrary::open(dir.join("models"))?;
        let svc = Arc::new(PrintService::new(models));

        let (tx, rx) = watch::channel(false);
        let cfg = ReconnectConfig {
            initial_backoff: Duration::from_secs(5),
            max_backoff: Duration::from_secs(10),
        };
        let handle = tokio::spawn({
            let sock = missing_sock.clone();
            async move { connect_and_run_with_shutdown(&sock, svc, cfg, rx).await }
        });

        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle).await???;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
