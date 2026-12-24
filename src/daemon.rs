// SPDX-License-Identifier: Apache-2.0

//! Outbound-only `AF_UNIX` `owod` v2 control-plane daemon session (`u32 BE` length-prefixed JSON):
//! verified `owo-ctl` transport connect (`0700`/`0600` modes, symlink refusal, `SO_NOSIGPIPE`,
//! `getpeereid`/`LOCAL_PEERTOKEN`/Team-ID peer-auth, cold-`launchd` post-`hello` re-verification,
//! terminal `SecurityHalted`) -> `hello` -> `service.register` -> `state.publish` -> reactive
//! `tokio::select!` loop with `owo_ctl::codec` framing, `StreamOpenNotify`, and `SCM_RIGHTS` SHM
//! camera handoffs.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use owo_ctl::error::{CtlError, ErrorObject};
use owo_ctl::peer::{PeerAuthPolicy, VerifiedPeer};
use owo_ctl::stream::{StreamFdKind, StreamTransport};
use owo_ctl::{
    StreamOpenNotify, is_conflict_error, is_launchd_socket_activation_peer, is_security_error,
};
use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::UnixStream;
use tokio::sync::watch;

use crate::core::backend::CameraFrameStream;
use crate::core::domain::PrinterTelemetry;
use crate::core::error::PrintError;
use crate::service::{
    PRINT_SERVICE_ID, PRINT_STATUS_STATE_KEY, PrintService, print_ability_manifest,
};
use crate::shm_camera::{ShmCameraWriter, pump_camera_stream_to_shm};

/// `owo-ctl` v2 protocol identifier.
pub const OWO_CTL_PROTOCOL: &str = owo_ctl::PROTOCOL_NAME;

/// `owo-ctl` v2 wire protocol version.
pub const OWO_CTL_VERSION: &str = owo_ctl::PROTOCOL_VERSION_STR;

/// Maximum control-plane frame payload size (`256 KiB`).
pub const MAX_FRAME_BYTES: usize = owo_ctl::MAX_FRAME_BYTES;

/// Maximum JSON nesting depth enforced before invoking `serde_json` (`64`).
pub const MAX_JSON_DEPTH: usize = owo_ctl::MAX_JSON_DEPTH;

/// Environment variable overriding the `owod` Unix socket path.
pub const ENV_OWO_CTL_SOCK: &str = "OWO_CTL_SOCK";

const OWO_CTL_CAPABILITIES: [&str; 3] = ["commands", "events.emit", "state.publish"];
const MAX_ERROR_MESSAGE_BYTES: usize = 1_024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_FD_RECV_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum concurrent `stream.open` SHM camera feeds served per `owod` session.
pub const MAX_CAMERA_SHM_STREAMS: usize = 16;

/// Canonical `stream.open` purpose identifier for live printer camera SHM streams.
pub const PRINT_CAMERA_STREAM_PURPOSE: &str = "print_camera";

/// Async provider resolving an on-demand `CameraFrameStream` for inbound `owod` `stream.open`
/// (`purpose: "print_camera"`) handoffs.
#[async_trait]
pub trait CameraStreamProvider: Send + Sync {
    async fn start_camera_stream(
        &self,
        printer_id: Option<&str>,
    ) -> Result<CameraFrameStream, PrintError>;

    /// Starts a camera stream with a direct SHM writer sink so RGBA8 hardware decoders can write
    /// directly into shared memory without per-frame channel allocations.
    async fn start_camera_stream_to_shm(
        &self,
        printer_id: Option<&str>,
        _writer: Arc<ShmCameraWriter>,
    ) -> Result<CameraFrameStream, PrintError> {
        self.start_camera_stream(printer_id).await
    }
}

static INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);
static SHUTDOWN_PIPE_WR_FD: AtomicI32 = AtomicI32::new(-1);
static SHUTDOWN_SIGNALLED: AtomicBool = AtomicBool::new(false);
// Process-lifetime self-pipe ends so the async-signal handler never races a closed fd.
static SHUTDOWN_PIPE: OnceLock<(
    std::os::unix::net::UnixStream,
    std::os::unix::net::UnixStream,
)> = OnceLock::new();

/// Errors returned by the `owod` daemon transport and session loop.
#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("owo-ctl error: {0}")]
    Ctl(CtlError),
    #[error("security halted (will not retry): {0}")]
    SecurityHalted(CtlError),
    #[error("protocol error: {0}")]
    Protocol(String),
}

impl DaemonError {
    /// Returns `true` when this error is a terminal host-security violation (`SecurityHalted`).
    #[must_use]
    pub const fn is_security_halted(&self) -> bool {
        matches!(self, Self::SecurityHalted(_))
    }
}

impl From<CtlError> for DaemonError {
    fn from(err: CtlError) -> Self {
        if is_security_error(&err) {
            Self::SecurityHalted(err)
        } else {
            Self::Ctl(err)
        }
    }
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

fn next_backoff(current: Duration, max_backoff: Duration) -> Duration {
    let floor = if current.is_zero() {
        Duration::from_millis(1)
    } else {
        current
    };
    let cap = max_backoff.max(floor);
    floor.saturating_mul(2).min(cap)
}

/// Resolves the `owod.sock` path via `owo_ctl::transport`:
/// `--socket` (validated) -> `$OWO_CTL_SOCK` -> `$OWO_RUNTIME_DIR/owod.sock` ->
/// `${OWO_HOME}/global/run/owod.sock` -> `~/.owo/global/run/owod.sock` -> Darwin user temp dir.
/// Fails closed instead of falling back to world-writable `/tmp`.
pub fn resolve_socket_path(cli_socket: Option<&Path>) -> Result<PathBuf, DaemonError> {
    if let Some(p) = cli_socket {
        owo_ctl::transport::validate_socket_path(p)?;
        return Ok(p.to_path_buf());
    }
    Ok(owo_ctl::transport::resolve_socket_path()?)
}

/// Resolves the build-appropriate [`PeerAuthPolicy`] via `owo_ctl::resolve_current_build_peer_auth`:
/// same-UID + `LOCAL_PEERTOKEN` in debug/test builds, plus `Security.framework` Team-ID
/// verification in release builds (or when `OWO_ENFORCE_CODE_SIGNING=1`).
pub fn default_peer_auth_policy() -> Result<PeerAuthPolicy, DaemonError> {
    Ok(owo_ctl::resolve_current_build_peer_auth()?.peer_policy)
}

pub(crate) async fn default_peer_auth_policy_async() -> Result<PeerAuthPolicy, DaemonError> {
    tokio::task::spawn_blocking(default_peer_auth_policy)
        .await
        .map_err(|err| DaemonError::Protocol(format!("peer-auth policy task join error: {err}")))?
}

fn build_hello_params(pid: u32, version: &str, instance_id: &str) -> Value {
    json!({
        "protocol": OWO_CTL_PROTOCOL,
        "protocol_version": OWO_CTL_VERSION,
        "min_protocol_version": OWO_CTL_VERSION,
        "max_frame_bytes": MAX_FRAME_BYTES,
        "role": "product",
        "client": {
            "service_id": PRINT_SERVICE_ID,
            "version": version,
            "pid": pid,
            "instance_id": instance_id,
        },
        "features": ["scm_rights"],
        "capabilities": OWO_CTL_CAPABILITIES,
    })
}

fn build_register_params(pid: u32, version: &str) -> Value {
    json!({
        "service_id": PRINT_SERVICE_ID,
        "version": version,
        "pid": pid,
        "capabilities": OWO_CTL_CAPABILITIES,
        "abilities": print_ability_manifest(),
    })
}

fn build_state_publish_notify(payload: &Map<String, Value>) -> Value {
    json!({
        "type": "notify",
        "method": "state.publish",
        "params": {
            "service_id": PRINT_SERVICE_ID,
            "key": PRINT_STATUS_STATE_KEY,
            "payload": payload,
        },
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

fn decode_json_frame_payload(buf: &[u8]) -> Result<Value, DaemonError> {
    if buf.is_empty() {
        return Err(CtlError::InvalidFrame("zero-length payload is forbidden".into()).into());
    }
    if matches!(buf.last(), Some(b'\n' | b'\r')) {
        return Err(
            CtlError::InvalidFrame("trailing CR/LF is forbidden on wire frames".into()).into(),
        );
    }
    let text = std::str::from_utf8(buf)
        .map_err(|err| CtlError::InvalidUtf8(format!("invalid UTF-8 payload: {err}")))?;
    owo_ctl::codec::check_json_depth(buf, MAX_JSON_DEPTH)?;
    Ok(serde_json::from_str(text)?)
}

/// Writes a single `u32 BE` length-prefixed JSON frame validated via `owo_ctl::codec`.
pub async fn write_json_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    value: &Value,
) -> Result<(), DaemonError> {
    let bytes = serde_json::to_vec(value)?;
    let len = u32::try_from(bytes.len()).map_err(|_| CtlError::FrameTooLarge {
        len: bytes.len(),
        max: MAX_FRAME_BYTES,
    })?;
    let _ = owo_ctl::codec::validate_frame_len(len, MAX_FRAME_BYTES)?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(&bytes).await?;
    writer.flush().await?;
    Ok(())
}

/// Reads a single `u32 BE` length-prefixed JSON frame with `owo_ctl::codec` header (`0xC000_0000`
/// & cap) and `MAX_JSON_DEPTH = 64` validation, returning `Ok(None)` on clean EOF.
pub async fn read_json_frame(stream: &mut UnixStream) -> Result<Option<Value>, DaemonError> {
    FrameReader::new().next_frame(stream).await
}

/// Cancel-safe exact-boundary `u32 BE` JSON frame reader for `tokio::select!`.
///
/// Reads only the exact 4-byte length header and exact `len`-byte JSON payload so bytes
/// following a `stream.open` notification (the 4-byte BE `stream_id` tag + `SCM_RIGHTS` FD)
/// are never over-read or desynced.
struct FrameReader {
    header: [u8; 4],
    header_pos: usize,
    body: Vec<u8>,
    body_pos: usize,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            header: [0u8; 4],
            header_pos: 0,
            body: Vec::new(),
            body_pos: 0,
        }
    }

    async fn next_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> Result<Option<Value>, DaemonError> {
        loop {
            if self.header_pos < 4 {
                let n = reader.read(&mut self.header[self.header_pos..]).await?;
                if n == 0 {
                    if self.header_pos == 0 {
                        return Ok(None);
                    }
                    return Err(DaemonError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated JSON frame header at EOF",
                    )));
                }
                self.header_pos += n;
                if self.header_pos < 4 {
                    continue;
                }
                let word = u32::from_be_bytes(self.header);
                let len = match owo_ctl::codec::validate_frame_len(word, MAX_FRAME_BYTES) {
                    Ok(len) => len,
                    Err(err) => {
                        self.header_pos = 0;
                        return Err(err.into());
                    }
                };
                self.body.resize(len, 0);
                self.body_pos = 0;
            }

            let n = reader.read(&mut self.body[self.body_pos..]).await?;
            if n == 0 {
                return Err(DaemonError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated JSON frame body at EOF",
                )));
            }
            self.body_pos += n;
            if self.body_pos == self.body.len() {
                let res = decode_json_frame_payload(&self.body);
                self.header_pos = 0;
                self.body_pos = 0;
                self.body.clear();
                return res.map(Some);
            }
        }
    }
}

/// Async wrapper around non-blocking `owo_ctl::stream` reads bridging `EAGAIN`
/// (`CtlError::Timeout`) back to `io::ErrorKind::WouldBlock` so Tokio clears readiness.
async fn try_ctl_read_async<T>(
    stream: &UnixStream,
    mut op: impl FnMut(RawFd) -> Result<T, CtlError>,
) -> Result<T, DaemonError> {
    loop {
        stream.readable().await?;
        let mut ctl_err: Option<CtlError> = None;
        let res = stream.try_io(Interest::READABLE, || match op(stream.as_raw_fd()) {
            Ok(val) => Ok(val),
            Err(CtlError::Timeout(_)) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
            Err(err) => {
                ctl_err = Some(err);
                Err(io::Error::other("owo-ctl stream read failed"))
            }
        });
        match res {
            Ok(val) => return Ok(val),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => {
                if let Some(ctl) = ctl_err {
                    return Err(ctl.into());
                }
                return Err(DaemonError::Io(err));
            }
        }
    }
}

fn decode_stream_open_notify(params: Map<String, Value>) -> Result<StreamOpenNotify, DaemonError> {
    let notify: StreamOpenNotify = serde_json::from_value(Value::Object(params))
        .map_err(|err| CtlError::InvalidParams(format!("malformed stream.open notify: {err}")))?;
    notify.validate()?;
    Ok(notify)
}

fn resolve_stream_fd_kind(notify: &StreamOpenNotify) -> Option<StreamFdKind> {
    if let Some(fd_kind) = notify.fd_kind {
        return Some(fd_kind);
    }
    match notify.transport {
        Some(StreamTransport::Shm) => Some(StreamFdKind::Shm),
        Some(StreamTransport::Fd) => Some(StreamFdKind::Socket),
        _ => None,
    }
}

/// Matches `"print_camera"` and extracts an optional target printer ID from validated
/// `StreamOpenNotify.extra` (`printer_id` or `device_id`).
fn parse_print_camera_target(notify: &StreamOpenNotify) -> Option<Option<String>> {
    if notify.purpose.trim() != PRINT_CAMERA_STREAM_PURPOSE {
        return None;
    }
    let explicit = notify
        .extra
        .get("printer_id")
        .or_else(|| notify.extra.get("device_id"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    Some(explicit)
}

struct ActiveCameraStream {
    cancel_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl ActiveCameraStream {
    fn stop(self) {
        let _ = self.cancel_tx.send(true);
        self.task.abort();
    }
}

#[derive(Default)]
struct ActiveCameraStreams {
    streams: HashMap<u32, ActiveCameraStream>,
}

impl ActiveCameraStreams {
    fn prune_finished(&mut self) {
        self.streams.retain(|_, active| !active.task.is_finished());
    }

    fn attach(&mut self, stream_id: u32, stream: ActiveCameraStream) {
        self.prune_finished();
        if let Some(prev) = self.streams.insert(stream_id, stream) {
            prev.stop();
        }
    }

    fn cancel(&mut self, stream_id: u32) {
        if let Some(active) = self.streams.remove(&stream_id) {
            active.stop();
        }
    }

    fn cancel_all(&mut self) {
        for (_, active) in self.streams.drain() {
            active.stop();
        }
    }

    fn can_accept(&mut self, stream_id: u32) -> bool {
        self.prune_finished();
        self.streams.contains_key(&stream_id) || self.streams.len() < MAX_CAMERA_SHM_STREAMS
    }
}

impl Drop for ActiveCameraStreams {
    fn drop(&mut self) {
        self.cancel_all();
    }
}

async fn handle_inbound_stream_open(
    stream: &UnixStream,
    params: Map<String, Value>,
    camera_provider: Option<&Arc<dyn CameraStreamProvider>>,
    active_streams: &mut ActiveCameraStreams,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    let notify = decode_stream_open_notify(params)?;
    let stream_id = notify.stream_id;
    let Some(expected_kind) = resolve_stream_fd_kind(&notify) else {
        return Ok(());
    };

    // Determine whether this stream can be served; if not, drain its trailing `SCM_RIGHTS` FD
    // via `owo_ctl::stream::drain_stream_fd` so subsequent JSON frame boundaries stay intact.
    let target = if expected_kind == StreamFdKind::Shm {
        match (
            parse_print_camera_target(&notify),
            camera_provider.map(Arc::clone),
        ) {
            (Some(printer_id), Some(provider)) => {
                if active_streams.can_accept(stream_id) {
                    Some((printer_id, provider))
                } else {
                    eprintln!(
                        "owo-printd: rejecting stream.open stream_id={stream_id} (max {MAX_CAMERA_SHM_STREAMS} concurrent SHM camera streams reached)"
                    );
                    None
                }
            }
            _ => None,
        }
    } else {
        None
    };

    let Some((printer_id, provider)) = target else {
        let drain_res = tokio::select! {
            biased;
            () = wait_shutdown(shutdown) => return Ok(()),
            res = tokio::time::timeout(
                STREAM_FD_RECV_TIMEOUT,
                try_ctl_read_async(stream, |fd| owo_ctl::stream::drain_stream_fd(fd, expected_kind)),
            ) => res,
        };
        match drain_res {
            Ok(Ok(_tag_stream_id)) => return Ok(()),
            Ok(Err(err)) => return Err(err),
            Err(_) => {
                return Err(DaemonError::Protocol(format!(
                    "timed out draining SCM_RIGHTS FD on stream.open stream_id={stream_id}"
                )));
            }
        }
    };

    let mut tag = [0u8; 4];
    let recv_res = tokio::select! {
        biased;
        () = wait_shutdown(shutdown) => return Ok(()),
        res = tokio::time::timeout(
            STREAM_FD_RECV_TIMEOUT,
            try_ctl_read_async(stream, |fd| {
                owo_ctl::stream::recv_stream_fd(fd, &mut tag, StreamFdKind::Shm)
            }),
        ) => res,
    };
    let (n, fd) = match recv_res {
        Ok(Ok(pair)) => pair,
        Ok(Err(err)) => return Err(err),
        Err(_) => {
            return Err(DaemonError::Protocol(format!(
                "timed out waiting for SCM_RIGHTS FD on stream.open stream_id={stream_id}"
            )));
        }
    };

    if n != 4 {
        drop(fd);
        return Err(DaemonError::Protocol(format!(
            "expected 4-byte stream_id tag on stream.open stream_id={stream_id}, got {n} bytes"
        )));
    }
    if u32::from_be_bytes(tag) != stream_id {
        drop(fd);
        return Ok(());
    }

    let writer = match ShmCameraWriter::from_received_fd(fd) {
        Ok(w) => Arc::new(w),
        Err(err) => {
            eprintln!("owo-printd: rejecting invalid SHM FD for stream_id={stream_id}: {err}");
            return Ok(());
        }
    };

    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let start_res = tokio::select! {
            biased;
            res = cancel_rx.wait_for(|&v| v) => {
                let _ = res;
                return;
            }
            res = provider.start_camera_stream_to_shm(printer_id.as_deref(), Arc::clone(&writer)) => res,
        };
        let frames = match start_res {
            Ok(frames) => frames,
            Err(err) => {
                eprintln!(
                    "owo-printd: failed starting camera stream for stream_id={stream_id}: {err}"
                );
                return;
            }
        };
        if let Err(err) = pump_camera_stream_to_shm(frames, writer, cancel_rx).await {
            eprintln!("owo-printd: camera SHM pump ended for stream_id={stream_id}: {err}");
        }
    });

    active_streams.attach(stream_id, ActiveCameraStream { cancel_tx, task });
    Ok(())
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|&v| v).await;
}

async fn send_request_expect_ok(
    frame_reader: &mut FrameReader,
    stream: &mut UnixStream,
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
    write_json_frame(stream, &req).await?;
    loop {
        let resp = frame_reader
            .next_frame(stream)
            .await?
            .ok_or_else(|| DaemonError::Protocol(format!("EOF waiting for '{method}' response")))?;
        match resp.get("type").and_then(Value::as_str) {
            Some("ping") => {
                let ts_ms = resp.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
                write_json_frame(stream, &json!({ "type": "pong", "ts_ms": ts_ms })).await?;
            }
            Some("notify") => {
                // Drain trailing SCM_RIGHTS FD if a `stream.open` arrives before the main loop
                // so frame boundaries stay synchronized (and malformed stream.open fails closed).
                if resp.get("method").and_then(Value::as_str) == Some("stream.open") {
                    let params = resp
                        .get("params")
                        .and_then(Value::as_object)
                        .cloned()
                        .unwrap_or_default();
                    let notify = decode_stream_open_notify(params)?;
                    if let Some(expected_kind) = resolve_stream_fd_kind(&notify) {
                        let _ = tokio::time::timeout(
                            STREAM_FD_RECV_TIMEOUT,
                            try_ctl_read_async(stream, |fd| {
                                owo_ctl::stream::drain_stream_fd(fd, expected_kind)
                            }),
                        )
                        .await
                        .map_err(|_| {
                            DaemonError::Protocol(
                                "timed out draining stream.open SCM_RIGHTS FD during handshake"
                                    .to_owned(),
                            )
                        })??;
                    }
                }
            }
            Some("res") if resp.get("id").and_then(Value::as_u64) == Some(id) => {
                let ok = resp.get("ok").and_then(Value::as_bool).unwrap_or(false);
                if !ok {
                    if let Some(err_val) = resp.get("error")
                        && let Ok(err_obj) = serde_json::from_value::<ErrorObject>(err_val.clone())
                    {
                        return Err(CtlError::Remote(err_obj).into());
                    }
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

/// Re-verifies peer credentials after `hello` completes when the initial connect landed on a cold
/// macOS `launchd` socket-activation stub (`uid == 0, pid == 1`).
fn reverify_post_hello_peer(
    initial_peer: &VerifiedPeer,
    policy: &PeerAuthPolicy,
    reverify: impl FnOnce(&PeerAuthPolicy) -> Result<VerifiedPeer, CtlError>,
) -> Result<VerifiedPeer, DaemonError> {
    if !is_launchd_socket_activation_peer(initial_peer.euid, initial_peer.pid) {
        return Ok(initial_peer.clone());
    }
    let refreshed = reverify(policy)?;
    if is_launchd_socket_activation_peer(refreshed.euid, refreshed.pid) {
        return Err(CtlError::PeerAuth(
            "cold launchd peer did not transition to user-UID daemon after hello handshake".into(),
        )
        .into());
    }
    if policy.verify_code_signing && refreshed.code_signing.is_none() {
        return Err(CtlError::PeerAuth(
            "post-handshake re-verification omitted required code-signing identity".into(),
        )
        .into());
    }
    Ok(refreshed)
}

/// Offloads cold-`launchd` post-`hello` peer re-verification to Tokio's blocking pool using a
/// duplicated `OwnedFd` so cancelling on timeout/shutdown never races closing `stream`.
pub(crate) async fn reverify_post_hello_peer_async(
    stream: &UnixStream,
    initial_peer: &VerifiedPeer,
    policy: &PeerAuthPolicy,
) -> Result<VerifiedPeer, DaemonError> {
    if !is_launchd_socket_activation_peer(initial_peer.euid, initial_peer.pid) {
        return Ok(initial_peer.clone());
    }
    // SAFETY: `F_DUPFD_CLOEXEC` atomically duplicates a live socket descriptor with `FD_CLOEXEC`.
    let dup_raw = unsafe { libc::fcntl(stream.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_raw < 0 {
        return Err(DaemonError::Io(io::Error::last_os_error()));
    }
    // SAFETY: `dup_raw` is a fresh descriptor returned by `fcntl`.
    let dup_fd = unsafe { OwnedFd::from_raw_fd(dup_raw) };
    let peer_clone = initial_peer.clone();
    let policy_clone = policy.clone();
    tokio::task::spawn_blocking(move || {
        reverify_post_hello_peer(&peer_clone, &policy_clone, |p| {
            owo_ctl::verify_client_peer_with_policy(dup_fd.as_raw_fd(), p)
        })
    })
    .await
    .map_err(|err| DaemonError::Protocol(format!("peer re-verification task join error: {err}")))?
}

enum SessionOutcome {
    Shutdown,
    Disconnected,
}

async fn perform_handshake(
    frame_reader: &mut FrameReader,
    stream: &mut UnixStream,
    service: &Arc<PrintService>,
    peer_ctx: Option<(&VerifiedPeer, &PeerAuthPolicy)>,
) -> Result<(Option<watch::Receiver<Option<PrinterTelemetry>>>, Map<String, Value>), DaemonError> {
    let pid = std::process::id();
    let version = env!("CARGO_PKG_VERSION");
    let instance_id = generate_instance_id(pid);

    // Client request IDs must be strictly odd (1, 3, 5, ...) per owo-ctl v2 parity rules.
    send_request_expect_ok(
        frame_reader,
        stream,
        1,
        "hello",
        build_hello_params(pid, version, &instance_id),
    )
    .await?;

    // Cold macOS launchd activation (uid == 0, pid == 1) must be re-verified against the real
    // user-UID `owod` peer via `LOCAL_PEERTOKEN` + `Security.framework` before registering.
    if let Some((initial_peer, policy)) = peer_ctx {
        let _verified = reverify_post_hello_peer_async(stream, initial_peer, policy).await?;
    }

    send_request_expect_ok(
        frame_reader,
        stream,
        3,
        "service.register",
        build_register_params(pid, version),
    )
    .await?;

    // Mark watch seen before publishing initial print.status to prevent duplicate emits.
    let mut telem_rx = service.default_telemetry_receiver();
    if let Some(ref mut rx) = telem_rx {
        let _ = rx.borrow_and_update();
    }
    let initial_status = service.current_status_payload();
    write_json_frame(stream, &build_state_publish_notify(&initial_status)).await?;

    Ok((telem_rx, initial_status))
}

async fn run_daemon_session_inner(
    mut stream: UnixStream,
    service: &Arc<PrintService>,
    camera_provider: Option<&Arc<dyn CameraStreamProvider>>,
    peer_ctx: Option<(&VerifiedPeer, &PeerAuthPolicy)>,
    shutdown: &mut watch::Receiver<bool>,
    handshaken: &mut bool,
) -> Result<SessionOutcome, DaemonError> {
    if *shutdown.borrow() {
        return Ok(SessionOutcome::Shutdown);
    }

    let mut frame_reader = FrameReader::new();
    let mut active_streams = ActiveCameraStreams::default();

    let (mut telem_rx, mut last_published) = tokio::select! {
        biased;
        () = wait_shutdown(shutdown) => {
            let _ = stream.shutdown().await;
            return Ok(SessionOutcome::Shutdown);
        }
        res = tokio::time::timeout(
            HANDSHAKE_TIMEOUT,
            perform_handshake(&mut frame_reader, &mut stream, service, peer_ctx),
        ) => {
            res.map_err(|_| DaemonError::Protocol("owod handshake timed out".to_owned()))??
        }
    };
    *handshaken = true;

    // Reactive state.publish + service.call + stream.open/close dispatch loop
    loop {
        tokio::select! {
            biased;
            () = wait_shutdown(shutdown) => {
                active_streams.cancel_all();
                let _ = stream.shutdown().await;
                return Ok(SessionOutcome::Shutdown);
            }
            telem_res = wait_telemetry_change(telem_rx.as_mut()) => {
                match telem_res {
                    Ok(()) => {
                        let next_payload = service.current_status_payload();
                        if next_payload != last_published {
                            write_json_frame(
                                &mut stream,
                                &build_state_publish_notify(&next_payload),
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
            frame_res = frame_reader.next_frame(&mut stream) => {
                let Some(frame) = frame_res? else {
                    active_streams.cancel_all();
                    return Ok(SessionOutcome::Disconnected);
                };
                let frame_type = frame.get("type").and_then(Value::as_str).unwrap_or("");
                match frame_type {
                    "ping" => {
                        let ts_ms = frame.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
                        write_json_frame(
                            &mut stream,
                            &json!({ "type": "pong", "ts_ms": ts_ms }),
                        )
                        .await?;
                    }
                    "notify" => {
                        let method = frame.get("method").and_then(Value::as_str).unwrap_or("");
                        let params = frame
                            .get("params")
                            .and_then(Value::as_object)
                            .cloned()
                            .unwrap_or_default();
                        match method {
                            "stream.open" => {
                                handle_inbound_stream_open(
                                    &stream,
                                    params,
                                    camera_provider,
                                    &mut active_streams,
                                    shutdown,
                                )
                                .await?;
                            }
                            "stream.close" => {
                                if let Some(stream_id) = params
                                    .get("stream_id")
                                    .and_then(Value::as_u64)
                                    .and_then(|v| u32::try_from(v).ok())
                                {
                                    active_streams.cancel(stream_id);
                                }
                            }
                            "hub.draining" => {
                                active_streams.cancel_all();
                                return Ok(SessionOutcome::Disconnected);
                            }
                            "lifecycle.quit" => {
                                active_streams.cancel_all();
                                let _ = stream.shutdown().await;
                                return Ok(SessionOutcome::Shutdown);
                            }
                            _ => {}
                        }
                    }
                    "req" => {
                        let Some(id) = frame.get("id").and_then(Value::as_u64).filter(|&v| v >= 1) else {
                            continue;
                        };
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
                                    write_json_frame(
                                        &mut stream,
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
                                    write_json_frame(
                                        &mut stream,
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
                            write_json_frame(
                                &mut stream,
                                &json!({
                                    "type": "res",
                                    "id": id,
                                    "ok": false,
                                    "error": {
                                        "code": "METHOD_NOT_FOUND",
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
    run_daemon_session_with_camera(stream, service, None).await
}

/// Runs a single `owod` v2 session with an optional on-demand `CameraStreamProvider` for
/// inbound `stream.open` (`purpose: "print_camera"`, `fd_kind: "shm"`) handoffs.
pub async fn run_daemon_session_with_camera(
    stream: UnixStream,
    service: Arc<PrintService>,
    camera_provider: Option<Arc<dyn CameraStreamProvider>>,
) -> Result<(), DaemonError> {
    let (_tx, mut shutdown_rx) = watch::channel(false);
    let mut handshaken = false;
    let _ = run_daemon_session_inner(
        stream,
        &service,
        camera_provider.as_ref(),
        None,
        &mut shutdown_rx,
        &mut handshaken,
    )
    .await?;
    Ok(())
}

async fn sleep_or_shutdown(delay: Duration, shutdown: &mut watch::Receiver<bool>) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    tokio::select! {
        biased;
        () = wait_shutdown(shutdown) => true,
        () = tokio::time::sleep(delay) => false,
    }
}

pub(crate) async fn connect_verified_async(
    socket_path: &Path,
    policy: &PeerAuthPolicy,
) -> Result<(UnixStream, VerifiedPeer), DaemonError> {
    let path = socket_path.to_path_buf();
    let policy = policy.clone();
    let (std_stream, peer) = tokio::task::spawn_blocking(move || {
        let (stream, peer) =
            owo_ctl::transport::connect_verified_with_policy(&path, CONNECT_TIMEOUT, &policy)?;
        stream
            .set_read_timeout(None)
            .map_err(|err| CtlError::io("clear read timeout", err))?;
        stream
            .set_write_timeout(None)
            .map_err(|err| CtlError::io("clear write timeout", err))?;
        stream
            .set_nonblocking(true)
            .map_err(|err| CtlError::io("set_nonblocking", err))?;
        Ok::<_, CtlError>((stream, peer))
    })
    .await
    .map_err(|err| DaemonError::Protocol(format!("connect task join error: {err}")))??;

    let stream = UnixStream::from_std(std_stream)?;
    Ok((stream, peer))
}

/// Connects outbound-only to `socket_path` with verified `owo-ctl` transport + peer auth and
/// exponential-backoff reconnection until `shutdown` fires or a security violation halts it.
pub async fn connect_and_run_with_shutdown(
    socket_path: &Path,
    service: Arc<PrintService>,
    config: ReconnectConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    connect_and_run_with_shutdown_and_camera(socket_path, service, None, config, shutdown).await
}

/// Connects outbound-only to `socket_path` with verified `owo-ctl` transport + build peer auth,
/// exponential-backoff reconnection, and an optional `CameraStreamProvider` for `stream.open` SHM.
pub async fn connect_and_run_with_shutdown_and_camera(
    socket_path: &Path,
    service: Arc<PrintService>,
    camera_provider: Option<Arc<dyn CameraStreamProvider>>,
    config: ReconnectConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    let policy = default_peer_auth_policy_async().await?;
    connect_and_run_with_shutdown_camera_and_policy(
        socket_path,
        service,
        camera_provider,
        config,
        policy,
        shutdown,
    )
    .await
}

/// Connects outbound-only to `socket_path` using an explicit [`PeerAuthPolicy`], halting
/// immediately (`DaemonError::SecurityHalted`, zero retry) on any host-security violation
/// and exiting cleanly on duplicate registration `CONFLICT`.
pub async fn connect_and_run_with_shutdown_camera_and_policy(
    socket_path: &Path,
    service: Arc<PrintService>,
    camera_provider: Option<Arc<dyn CameraStreamProvider>>,
    config: ReconnectConfig,
    policy: PeerAuthPolicy,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    owo_ctl::transport::validate_socket_path(socket_path)?;
    let mut backoff = config.initial_backoff;

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }

        let (stream, peer) = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => return Ok(()),
            res = connect_verified_async(socket_path, &policy) => match res {
                Ok(pair) => pair,
                Err(err) if err.is_security_halted() => {
                    eprintln!(
                        "owo-printd: security halt connecting to {}: {err}",
                        socket_path.display()
                    );
                    return Err(err);
                }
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
            }
        };

        let mut handshaken = false;
        match run_daemon_session_inner(
            stream,
            &service,
            camera_provider.as_ref(),
            Some((&peer, &policy)),
            &mut shutdown,
            &mut handshaken,
        )
        .await
        {
            Ok(SessionOutcome::Shutdown) => return Ok(()),
            Err(err) if err.is_security_halted() => {
                eprintln!(
                    "owo-printd: security halt during owod session on {}: {err}",
                    socket_path.display()
                );
                return Err(err);
            }
            Err(DaemonError::Ctl(ref ctl)) if is_conflict_error(ctl) => {
                eprintln!(
                    "owo-printd: duplicate service registration conflict on {}; exiting cleanly ({ctl})",
                    socket_path.display()
                );
                return Ok(());
            }
            outcome => {
                if handshaken {
                    backoff = config.initial_backoff;
                }
                if let Err(err) = outcome {
                    eprintln!(
                        "owo-printd: owod session ended ({err}); reconnecting in {}ms",
                        backoff.as_millis()
                    );
                }
                if sleep_or_shutdown(backoff, &mut shutdown).await {
                    return Ok(());
                }
                backoff = next_backoff(backoff, config.max_backoff);
            }
        }
    }
}

#[cfg(target_os = "macos")]
unsafe fn errno_ptr() -> *mut libc::c_int {
    // SAFETY: macOS libc exports `__error` returning thread-local errno storage.
    unsafe { libc::__error() }
}

#[cfg(not(target_os = "macos"))]
unsafe fn errno_ptr() -> *mut libc::c_int {
    // SAFETY: POSIX/Linux libc exports `__errno_location` returning thread-local errno storage.
    unsafe { libc::__errno_location() }
}

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    // SAFETY: preserving thread-local errno across async-signal-safe `libc::write`.
    let saved_errno = unsafe { *errno_ptr() };
    SHUTDOWN_SIGNALLED.store(true, Ordering::SeqCst);
    let fd = SHUTDOWN_PIPE_WR_FD.load(Ordering::Acquire);
    if fd >= 0 {
        let byte = [1u8];
        // SAFETY: `libc::write` is POSIX async-signal-safe; `fd` is a process-lifetime non-blocking
        // local socket write end stored in `SHUTDOWN_PIPE_WRITE`.
        unsafe {
            let _ = libc::write(fd, byte.as_ptr().cast(), 1);
        }
    }
    // SAFETY: restoring thread-local errno before returning from signal handler.
    unsafe {
        *errno_ptr() = saved_errno;
    }
}

struct ShutdownSignalGuard {
    watcher_task: tokio::task::JoinHandle<()>,
}

impl Drop for ShutdownSignalGuard {
    fn drop(&mut self) {
        self.watcher_task.abort();
    }
}

// shortcut: uses raw libc::sigaction + self-pipe because Cargo.toml keeps tokio's "signal" feature off;
// upgrade to tokio::signal::unix when Cargo.toml enables tokio's "signal" feature.
fn install_shutdown_signal_watcher() -> io::Result<(ShutdownSignalGuard, watch::Receiver<bool>)> {
    let (read_ref, write_ref) = match SHUTDOWN_PIPE.get() {
        Some(pair) => pair,
        None => {
            let (read_std, write_std) = std::os::unix::net::UnixStream::pair()?;
            read_std.set_nonblocking(true)?;
            write_std.set_nonblocking(true)?;
            SHUTDOWN_PIPE.get_or_init(|| (read_std, write_std))
        }
    };
    // Clone & register with Tokio BEFORE publishing the fd or installing signal handlers.
    let mut read_async = UnixStream::from_std(read_ref.try_clone()?)?;

    SHUTDOWN_PIPE_WR_FD.store(write_ref.as_raw_fd(), Ordering::Release);

    // SAFETY: `handle_shutdown_signal` is an `extern "C"` function that performs only
    // async-signal-safe atomic stores, errno save/restore, and a non-blocking `libc::write`.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        let mut prev_term: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_shutdown_signal as *const () as usize;
        sa.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&raw mut sa.sa_mask);
        if libc::sigaction(libc::SIGTERM, &raw const sa, &raw mut prev_term) != 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::sigaction(libc::SIGINT, &raw const sa, std::ptr::null_mut()) != 0 {
            let err = io::Error::last_os_error();
            let _ = libc::sigaction(libc::SIGTERM, &raw const prev_term, std::ptr::null_mut());
            return Err(err);
        }
    }

    let already_signalled = SHUTDOWN_SIGNALLED.load(Ordering::SeqCst);
    let (shutdown_tx, shutdown_rx) = watch::channel(already_signalled);

    let watcher_task = tokio::spawn(async move {
        let mut buf = [0u8; 16];
        loop {
            match read_async.read(&mut buf).await {
                Ok(n) if n > 0 => {
                    let _ = shutdown_tx.send(true);
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Ok(_) | Err(_) => break,
            }
        }
    });

    Ok((ShutdownSignalGuard { watcher_task }, shutdown_rx))
}

/// Connects outbound-only to `socket_path` over `AF_UNIX`, reconnects with exponential backoff,
/// and exits cleanly on `SIGTERM` or `SIGINT`.
pub async fn connect_and_run(
    socket_path: &Path,
    service: Arc<PrintService>,
) -> Result<(), DaemonError> {
    connect_and_run_with_camera(socket_path, service, None).await
}

/// Connects outbound-only to `socket_path` over `AF_UNIX` with an optional on-demand
/// `CameraStreamProvider` for `owod` `stream.open` SHM camera streaming.
pub async fn connect_and_run_with_camera(
    socket_path: &Path,
    service: Arc<PrintService>,
    camera_provider: Option<Arc<dyn CameraStreamProvider>>,
) -> Result<(), DaemonError> {
    let (_guard, shutdown_rx) = install_shutdown_signal_watcher()?;
    connect_and_run_with_shutdown_and_camera(
        socket_path,
        service,
        camera_provider,
        ReconnectConfig::default(),
        shutdown_rx,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::ModelLibrary;
    use owo_ctl::peer::{CallerOrigin, PeerCodeSigningIdentity};
    use std::os::unix::fs::PermissionsExt;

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

    #[test]
    fn resolve_socket_path_rejects_traversal_and_never_falls_back_to_tmp() {
        assert!(resolve_socket_path(Some(Path::new("/var/run/../tmp/owod.sock"))).is_err());
        assert!(resolve_socket_path(Some(Path::new(""))).is_err());
        // With no env/home/darwin_tmp, owo-ctl transport resolver fails closed (no /tmp fallback).
        let missing = owo_ctl::transport::resolve_socket_path_with_home(None, None, None, None, None);
        assert!(missing.is_err());
    }

    #[test]
    fn cold_launchd_post_hello_reverification_fails_closed_until_user_daemon_verified()
    -> Result<(), DaemonError> {
        let launchd_peer = VerifiedPeer {
            euid: 0,
            egid: 0,
            pid: 1,
            pidversion: 1,
            audit_token: [0, 0, 0, 0, 0, 1, 0, 1],
            code_signing: None,
            origin: CallerOrigin::LocalCli,
        };
        let signed_user_peer = VerifiedPeer {
            euid: 501,
            egid: 20,
            pid: 4242,
            pidversion: 1,
            audit_token: [0, 501, 20, 0, 0, 4242, 0, 1],
            code_signing: Some(PeerCodeSigningIdentity {
                signing_identifier: Some("dev.owo.owod".into()),
                team_identifier: Some("TEAM123456".into()),
                is_adhoc: false,
                is_valid: true,
            }),
            origin: CallerOrigin::LocalCli,
        };
        let strict_policy = PeerAuthPolicy {
            verify_code_signing: true,
            required_team_id: Some("TEAM123456".into()),
            ..PeerAuthPolicy::default()
        };

        // 1. Still launchd after hello -> SecurityHalted.
        let still_launchd =
            reverify_post_hello_peer(&launchd_peer, &strict_policy, |_| Ok(launchd_peer.clone()));
        assert!(matches!(still_launchd, Err(DaemonError::SecurityHalted(_))));

        // 2. Missing code signing when required -> SecurityHalted.
        let unsigned_peer = VerifiedPeer {
            code_signing: None,
            ..signed_user_peer.clone()
        };
        let missing_sig =
            reverify_post_hello_peer(&launchd_peer, &strict_policy, |_| Ok(unsigned_peer));
        assert!(matches!(missing_sig, Err(DaemonError::SecurityHalted(_))));

        // 3. Reverify PeerAuth failure -> SecurityHalted.
        let auth_err = reverify_post_hello_peer(&launchd_peer, &strict_policy, |_| {
            Err(CtlError::PeerAuth("team mismatch".into()))
        });
        assert!(matches!(auth_err, Err(DaemonError::SecurityHalted(_))));

        // 4. Transitioned to signed user-UID owod -> succeeds.
        let ok = reverify_post_hello_peer(&launchd_peer, &strict_policy, |_| {
            Ok(signed_user_peer.clone())
        })?;
        assert_eq!(ok.pid, 4242);
        Ok(())
    }

    #[test]
    fn stream_open_notify_extracts_extra_device_id_and_printer_id() -> Result<(), DaemonError> {
        let mut params = Map::new();
        params.insert("stream_id".into(), json!(7));
        params.insert("purpose".into(), json!("print_camera"));
        params.insert("transport".into(), json!("shm"));
        params.insert("fd_kind".into(), json!("shm"));
        params.insert("device_id".into(), json!("h2c-studio"));

        let notify = decode_stream_open_notify(params)?;
        assert_eq!(resolve_stream_fd_kind(&notify), Some(StreamFdKind::Shm));
        assert_eq!(
            parse_print_camera_target(&notify),
            Some(Some("h2c-studio".to_owned()))
        );
        Ok(())
    }

    #[tokio::test]
    async fn connect_and_run_with_shutdown_exits_cleanly_during_backoff()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("owo-printd-backoff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir)?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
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
        // A spurious `false` update must not exit early; only `true` triggers shutdown.
        let _ = tx.send(false);
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!handle.is_finished());

        let _ = tx.send(true);
        tokio::time::timeout(Duration::from_secs(1), handle).await???;
        let _ = std::fs::remove_dir_all(&dir);
        Ok(())
    }
}
