// SPDX-License-Identifier: Apache-2.0

//! Outbound-only `AF_UNIX` `owod` v2 control-plane daemon session (`u32 BE` length-prefixed JSON):
//! `hello` -> `service.register` -> `state.publish` -> reactive `state.publish` + `service.call`
//! loop, with exponential-backoff reconnection and graceful `SIGTERM`/`SIGINT` shutdown.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Interest};
use tokio::net::UnixStream;
use tokio::sync::watch;

use crate::core::backend::{CameraFrameStream, PrinterBackend};
use crate::core::domain::PrinterTelemetry;
use crate::core::error::PrintError;
use crate::service::{
    PRINT_SERVICE_ID, PRINT_STATUS_STATE_KEY, PrintService, print_ability_manifest,
};
use crate::shm_camera::{ShmCameraWriter, pump_camera_stream_to_shm};

/// `owo-ctl` v2 protocol identifier.
pub const OWO_CTL_PROTOCOL: &str = "owo-ctl";

/// `owo-ctl` v2 wire protocol version.
pub const OWO_CTL_VERSION: &str = "2.0.0";

/// Maximum control-plane frame payload size (`256 KiB`).
pub const MAX_FRAME_BYTES: usize = 262_144;

/// Environment variable overriding the `owod` Unix socket path.
pub const ENV_OWO_CTL_SOCK: &str = "OWO_CTL_SOCK";

const OWO_CTL_CAPABILITIES: [&str; 3] = ["commands", "events.emit", "state.publish"];
const MAX_ERROR_MESSAGE_BYTES: usize = 1_024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const STREAM_FD_RECV_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RECV_CMSG_FDS: usize = 8;

/// Maximum concurrent `stream.open` SHM camera feeds served per `owod` session.
pub const MAX_CAMERA_SHM_STREAMS: usize = 16;

/// Canonical `stream.open` purpose identifier for live printer camera SHM streams.
pub const PRINT_CAMERA_STREAM_PURPOSE: &str = "print_camera";

/// Expected POSIX file descriptor kind verified via `fstat(2)` on `SCM_RIGHTS` receipt,
/// matching `owo-ctl/src/stream.rs` (`StreamFdKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StreamFdKind {
    Socket,
    Shm,
    Blob,
}

/// Async provider resolving an on-demand `CameraFrameStream` for inbound `owod` `stream.open`
/// (`purpose: "print_camera"`) handoffs.
#[async_trait]
pub trait CameraStreamProvider: Send + Sync {
    async fn start_camera_stream(
        &self,
        printer_id: Option<&str>,
    ) -> Result<CameraFrameStream, PrintError>;
}

/// Registry mapping printer IDs to `PrinterBackend`s for `stream.open` camera handoffs.
#[derive(Default)]
pub struct CameraBackendRegistry {
    backends: BTreeMap<String, Arc<dyn PrinterBackend>>,
    default_printer_id: Option<String>,
}

impl CameraBackendRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, printer_id: impl Into<String>, backend: Arc<dyn PrinterBackend>) {
        let id = printer_id.into();
        if self.default_printer_id.is_none() {
            self.default_printer_id = Some(id.clone());
        }
        self.backends.insert(id, backend);
    }
}

#[async_trait]
impl CameraStreamProvider for CameraBackendRegistry {
    async fn start_camera_stream(
        &self,
        printer_id: Option<&str>,
    ) -> Result<CameraFrameStream, PrintError> {
        let backend = match printer_id {
            Some(id) => self.backends.get(id).ok_or_else(|| {
                PrintError::ConfigError(format!("unknown printer_id '{id}' for camera stream"))
            })?,
            None => self
                .default_printer_id
                .as_deref()
                .and_then(|id| self.backends.get(id))
                .or_else(|| self.backends.values().next())
                .ok_or_else(|| {
                    PrintError::ConfigError("no printer backend configured for camera stream".to_owned())
                })?,
        };
        backend.start_camera_stream().await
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

fn next_backoff(current: Duration, max_backoff: Duration) -> Duration {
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

/// Writes a single `u32 BE` length-prefixed JSON frame.
pub async fn write_json_frame<W: AsyncWrite + Unpin>(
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
                if (word & 0xC000_0000) != 0 {
                    self.header_pos = 0;
                    return Err(DaemonError::Protocol(format!(
                        "unsupported non-JSON or reserved frame header word {word:#010x}"
                    )));
                }
                let len = word as usize;
                if len == 0 || len > MAX_FRAME_BYTES {
                    self.header_pos = 0;
                    return Err(DaemonError::Protocol(format!(
                        "inbound frame size {len} outside 1..={MAX_FRAME_BYTES}"
                    )));
                }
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
                let val: Value = serde_json::from_slice(&self.body)?;
                self.header_pos = 0;
                self.body_pos = 0;
                self.body.clear();
                return Ok(Some(val));
            }
        }
    }
}

fn set_fd_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: `F_GETFD` takes no variadic argument.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if (flags & libc::FD_CLOEXEC) != 0 {
        return Ok(());
    }
    // SAFETY: `F_SETFD` takes a single `c_int` flag mask.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn set_nosigpipe_best_effort(fd: RawFd) -> io::Result<()> {
    let one: libc::c_int = 1;
    // SAFETY: `SO_NOSIGPIPE` accepts a `c_int` boolean option value.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            (&raw const one).cast::<libc::c_void>(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::EINVAL | libc::ENOTCONN)) {
        return Ok(());
    }
    Err(err)
}

#[cfg(not(target_os = "macos"))]
fn set_nosigpipe_best_effort(_fd: RawFd) -> io::Result<()> {
    Ok(())
}

fn verify_received_fd_kind(fd: RawFd, expected: StreamFdKind) -> io::Result<()> {
    // SAFETY: `libc::stat` is plain C POD valid when zeroed.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is valid writable memory for `fstat`.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let file_type = st.st_mode & libc::S_IFMT;
    match expected {
        StreamFdKind::Socket => {
            if file_type != libc::S_IFSOCK {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected S_IFSOCK for Socket stream FD, got mode {:#o}", st.st_mode),
                ));
            }
        }
        StreamFdKind::Shm => {
            if file_type != libc::S_IFREG {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected S_IFREG for Shm stream FD, got mode {:#o}", st.st_mode),
                ));
            }
            if st.st_nlink != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("shm FD must be unlinked (st_nlink == 0), got {}", st.st_nlink),
                ));
            }
            // SAFETY: `geteuid()` is infallible and thread-safe.
            let expected_uid = unsafe { libc::geteuid() };
            if st.st_uid != expected_uid {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("shm FD uid {} does not match euid {expected_uid}", st.st_uid),
                ));
            }
            let perm = u32::from(st.st_mode) & 0o7777;
            if perm != 0o600 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("shm FD mode must be 0600, got {perm:#o}"),
                ));
            }
        }
        StreamFdKind::Blob => {
            if file_type != libc::S_IFREG {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("expected S_IFREG for Blob stream FD, got mode {:#o}", st.st_mode),
                ));
            }
            // SAFETY: `F_GETFL` takes no variadic argument.
            let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            if fl < 0 {
                return Err(io::Error::last_os_error());
            }
            if (fl & libc::O_ACCMODE) != libc::O_RDONLY {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "blob stream FD must be opened O_RDONLY",
                ));
            }
        }
    }
    Ok(())
}

/// Sends `payload` (`>= 1` B) accompanied by exactly one POSIX file descriptor via `SCM_RIGHTS`,
/// matching `owo-ctl/src/stream.rs::send_stream_fd`.
pub fn send_stream_fd(
    sock_fd: RawFd,
    payload: &[u8],
    fd: BorrowedFd<'_>,
) -> Result<usize, DaemonError> {
    if payload.is_empty() {
        return Err(DaemonError::Protocol(
            "SCM_RIGHTS sendmsg requires at least 1 byte of payload".to_owned(),
        ));
    }
    set_nosigpipe_best_effort(sock_fd)?;

    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let fd_bytes = size_of::<RawFd>() as libc::c_uint;
    // SAFETY: `CMSG_SPACE` is a pure size calculation.
    let cmsg_space = unsafe { libc::CMSG_SPACE(fd_bytes) } as usize;
    let mut cmsg_buf = vec![0u64; cmsg_space.div_ceil(size_of::<u64>())];

    // SAFETY: `msghdr` is a plain C POD struct valid when zeroed.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();
    msg.msg_controllen = cmsg_space as _;

    // SAFETY: `msg_control` is 8-byte aligned and sized via `CMSG_SPACE`.
    let Some(cmsg_nn) = NonNull::new(unsafe { libc::CMSG_FIRSTHDR(&msg) }) else {
        return Err(DaemonError::Protocol(
            "CMSG_FIRSTHDR returned null while building SCM_RIGHTS message".to_owned(),
        ));
    };
    let cmsg = cmsg_nn.as_ptr();
    let raw_fd = fd.as_raw_fd();
    // SAFETY: `cmsg` points within `cmsg_buf` with room for one `RawFd`.
    unsafe {
        (*cmsg).cmsg_level = libc::SOL_SOCKET;
        (*cmsg).cmsg_type = libc::SCM_RIGHTS;
        (*cmsg).cmsg_len = libc::CMSG_LEN(fd_bytes) as _;
        ptr::write_unaligned(libc::CMSG_DATA(cmsg).cast::<RawFd>(), raw_fd);
    }

    #[cfg(target_os = "linux")]
    let flags = libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = 0;

    loop {
        // SAFETY: `msg`, `iov`, `payload`, and `cmsg_buf` remain live across `sendmsg`.
        let rc = unsafe { libc::sendmsg(sock_fd, &msg, flags) };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(DaemonError::Io(err));
    }
}

fn try_recv_stream_fd(
    sock_fd: RawFd,
    buf: &mut [u8],
    expected_kind: StreamFdKind,
) -> io::Result<(usize, OwnedFd)> {
    if buf.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "SCM_RIGHTS recvmsg requires a non-empty payload buffer",
        ));
    }
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let fd_array_bytes = (MAX_RECV_CMSG_FDS * size_of::<RawFd>()) as libc::c_uint;
    // SAFETY: `CMSG_SPACE` is a pure size calculation.
    let cmsg_space = unsafe { libc::CMSG_SPACE(fd_array_bytes) } as usize;
    // Pre-fill with `0xFF` (`-1`) so unwritten slots can never look like FD 0.
    let mut cmsg_buf = vec![u64::MAX; cmsg_space.div_ceil(size_of::<u64>())];

    // SAFETY: `msghdr` is a plain C POD struct valid when zeroed.
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast::<libc::c_void>();

    let received_bytes = loop {
        msg.msg_controllen = cmsg_space as _;
        msg.msg_flags = 0;
        // SAFETY: `msg`, `iov`, `buf`, and `cmsg_buf` remain live across `recvmsg`.
        let rc = unsafe { libc::recvmsg(sock_fd, &mut msg, 0) };
        if rc >= 0 {
            break rc as usize;
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(err);
    };

    // Immediately adopt every kernel-installed FD into `OwnedFd` and set `FD_CLOEXEC`
    // so zero descriptors leak on any error return.
    let mut received_fds: Vec<OwnedFd> = Vec::new();
    let mut cloexec_err: Option<io::Error> = None;
    let ctrl_start = cmsg_buf.as_ptr() as usize;
    let ctrl_len = (msg.msg_controllen as usize).min(cmsg_space);
    let ctrl_end = ctrl_start.saturating_add(ctrl_len);
    // SAFETY: `CMSG_LEN(0)` computes the fixed header overhead of `cmsghdr`.
    let cmsg_hdr_len = unsafe { libc::CMSG_LEN(0) } as usize;
    // SAFETY: `msg` was populated by a successful `recvmsg` call with `cmsg_buf` live.
    let mut cmsg = if ctrl_len >= size_of::<libc::cmsghdr>() {
        NonNull::new(unsafe { libc::CMSG_FIRSTHDR(&msg) })
    } else {
        None
    };

    while let Some(cmsg_nn) = cmsg {
        let cmsg_ptr = cmsg_nn.as_ptr();
        let cmsg_addr = cmsg_ptr as usize;
        if cmsg_addr < ctrl_start
            || cmsg_addr.saturating_add(size_of::<libc::cmsghdr>()) > ctrl_end
        {
            break;
        }
        // SAFETY: `cmsg_nn` is bounds-checked inside `[ctrl_start, ctrl_end)`.
        let hdr = unsafe { ptr::read_unaligned(cmsg_ptr) };
        let (level, ty, raw_len) = (hdr.cmsg_level, hdr.cmsg_type, hdr.cmsg_len as usize);
        if raw_len < size_of::<libc::cmsghdr>() {
            break;
        }
        let bounded_len = raw_len.min(ctrl_end.saturating_sub(cmsg_addr));
        if level == libc::SOL_SOCKET && ty == libc::SCM_RIGHTS && bounded_len > cmsg_hdr_len {
            // SAFETY: `CMSG_DATA` returns a pointer inside `cmsg_buf`.
            let data_ptr = unsafe { libc::CMSG_DATA(cmsg_ptr) };
            let data_addr = data_ptr as usize;
            let max_data_bytes = ctrl_end.saturating_sub(data_addr);
            let data_bytes = bounded_len.saturating_sub(cmsg_hdr_len).min(max_data_bytes);
            let count = data_bytes / size_of::<RawFd>();
            for idx in 0..count {
                // SAFETY: `idx * size_of::<RawFd>()` stays within `[data_addr, ctrl_end)`.
                let raw = unsafe {
                    ptr::read_unaligned(data_ptr.add(idx * size_of::<RawFd>()).cast::<RawFd>())
                };
                if raw >= 0 {
                    // SAFETY: `raw` is a fresh FD installed by the kernel via `recvmsg`.
                    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
                    if cloexec_err.is_none()
                        && let Err(err) = set_fd_cloexec(owned.as_raw_fd())
                    {
                        cloexec_err = Some(err);
                    }
                    received_fds.push(owned);
                }
            }
        }
        // SAFETY: Advances to the next control header within `cmsg_buf` or returns null.
        let next = NonNull::new(unsafe { libc::CMSG_NXTHDR(&msg, cmsg_ptr) });
        if let Some(next_nn) = next
            && (next_nn.as_ptr() as usize) <= cmsg_addr
        {
            break;
        }
        cmsg = next;
    }

    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "SCM_RIGHTS control message truncated (MSG_CTRUNC)",
        ));
    }
    if received_bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF while receiving SCM_RIGHTS FD",
        ));
    }
    if let Some(err) = cloexec_err {
        return Err(err);
    }
    if received_fds.len() > 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected 1 FD via SCM_RIGHTS, received {} (> 1)", received_fds.len()),
        ));
    }
    let Some(fd) = received_fds.pop() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected 1 FD via SCM_RIGHTS, received 0",
        ));
    };

    verify_received_fd_kind(fd.as_raw_fd(), expected_kind)?;
    if expected_kind == StreamFdKind::Socket {
        set_nosigpipe_best_effort(fd.as_raw_fd())?;
    }
    Ok((received_bytes, fd))
}

/// Receives `>= 1` B of payload and exactly one `SCM_RIGHTS` FD synchronously (blocking or non-blocking).
pub fn recv_stream_fd(
    sock_fd: RawFd,
    buf: &mut [u8],
    expected_kind: StreamFdKind,
) -> Result<(usize, OwnedFd), DaemonError> {
    try_recv_stream_fd(sock_fd, buf, expected_kind).map_err(DaemonError::Io)
}

async fn recv_stream_fd_async(
    stream: &UnixStream,
    buf: &mut [u8],
    expected_kind: StreamFdKind,
) -> Result<(usize, OwnedFd), DaemonError> {
    loop {
        stream.readable().await?;
        match stream.try_io(Interest::READABLE, || {
            try_recv_stream_fd(stream.as_raw_fd(), buf, expected_kind)
        }) {
            Ok(res) => return Ok(res),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(DaemonError::Io(err)),
        }
    }
}

fn resolve_stream_fd_kind(params: &Map<String, Value>) -> Option<StreamFdKind> {
    if let Some(fd_kind) = params.get("fd_kind").and_then(Value::as_str) {
        return match fd_kind {
            "shm" => Some(StreamFdKind::Shm),
            "socket" => Some(StreamFdKind::Socket),
            "blob" => Some(StreamFdKind::Blob),
            _ => None,
        };
    }
    match params.get("transport").and_then(Value::as_str) {
        Some("shm") => Some(StreamFdKind::Shm),
        Some("fd") => Some(StreamFdKind::Socket),
        _ => None,
    }
}

/// Matches `"print_camera"` or `"print_camera:<printer_id>"` and resolves an optional `printer_id`.
fn parse_print_camera_purpose(params: &Map<String, Value>) -> Option<Option<String>> {
    let purpose = params.get("purpose").and_then(Value::as_str)?.trim();
    if purpose == PRINT_CAMERA_STREAM_PURPOSE {
        let explicit = params
            .get("printer_id")
            .or_else(|| params.get("device_id"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        return Some(explicit);
    }
    if let Some(suffix) = purpose.strip_prefix("print_camera:") {
        let trimmed = suffix.trim();
        if !trimmed.is_empty() {
            return Some(Some(trimmed.to_owned()));
        }
    }
    None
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
    fn attach(&mut self, stream_id: u32, stream: ActiveCameraStream) {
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

    fn can_accept(&self, stream_id: u32) -> bool {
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
    params: &Map<String, Value>,
    camera_provider: Option<&Arc<dyn CameraStreamProvider>>,
    active_streams: &mut ActiveCameraStreams,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    let Some(stream_id) = params
        .get("stream_id")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    else {
        return Ok(());
    };
    let Some(expected_kind) = resolve_stream_fd_kind(params) else {
        return Ok(());
    };

    // Always drain the 4-byte BE `stream_id` tag + 1 FD via `SCM_RIGHTS` so non-SHM or
    // unrecognized stream handoffs never desync subsequent JSON frame boundaries.
    let mut tag = [0u8; 4];
    let recv_res = tokio::select! {
        biased;
        () = wait_shutdown(shutdown) => return Ok(()),
        res = tokio::time::timeout(
            STREAM_FD_RECV_TIMEOUT,
            recv_stream_fd_async(stream, &mut tag, expected_kind),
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

    if n != 4 || u32::from_be_bytes(tag) != stream_id {
        drop(fd);
        return Ok(());
    }
    if expected_kind != StreamFdKind::Shm {
        drop(fd);
        return Ok(());
    }
    let Some(printer_id) = parse_print_camera_purpose(params) else {
        drop(fd);
        return Ok(());
    };
    if !active_streams.can_accept(stream_id) {
        eprintln!(
            "owo-printd: rejecting stream.open stream_id={stream_id} (max {MAX_CAMERA_SHM_STREAMS} concurrent SHM camera streams reached)"
        );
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

    let Some(provider) = camera_provider.map(Arc::clone) else {
        return Ok(());
    };

    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let task = tokio::spawn(async move {
        let start_res = tokio::select! {
            biased;
            res = cancel_rx.wait_for(|&v| v) => {
                let _ = res;
                return;
            }
            res = provider.start_camera_stream(printer_id.as_deref()) => res,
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
}

async fn perform_handshake(
    frame_reader: &mut FrameReader,
    stream: &mut UnixStream,
    service: &Arc<PrintService>,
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
            perform_handshake(&mut frame_reader, &mut stream, service),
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
                                    &params,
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

/// Connects outbound-only to `socket_path` with exponential-backoff reconnection until `shutdown` fires.
pub async fn connect_and_run_with_shutdown(
    socket_path: &Path,
    service: Arc<PrintService>,
    config: ReconnectConfig,
    shutdown: watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    connect_and_run_with_shutdown_and_camera(socket_path, service, None, config, shutdown).await
}

/// Connects outbound-only to `socket_path` with exponential-backoff reconnection and an optional
/// `CameraStreamProvider` for `owod` `stream.open` SHM camera streaming.
pub async fn connect_and_run_with_shutdown_and_camera(
    socket_path: &Path,
    service: Arc<PrintService>,
    camera_provider: Option<Arc<dyn CameraStreamProvider>>,
    config: ReconnectConfig,
    mut shutdown: watch::Receiver<bool>,
) -> Result<(), DaemonError> {
    let mut backoff = config.initial_backoff;

    loop {
        if *shutdown.borrow() {
            return Ok(());
        }

        let stream = tokio::select! {
            biased;
            () = wait_shutdown(&mut shutdown) => return Ok(()),
            res = UnixStream::connect(socket_path) => match res {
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
            }
        };

        let mut handshaken = false;
        match run_daemon_session_inner(
            stream,
            &service,
            camera_provider.as_ref(),
            &mut shutdown,
            &mut handshaken,
        )
        .await
        {
            Ok(SessionOutcome::Shutdown) => return Ok(()),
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

// shortcut: uses raw libc::sigaction + self-pipe because Cargo.toml is locked outside #6;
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
