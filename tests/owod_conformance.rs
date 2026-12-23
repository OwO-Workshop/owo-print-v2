// SPDX-License-Identifier: Apache-2.0

//! Tier 2/4/5 real `owod` / `owo` conformance and Control Parity (`PROG-104`) suite:
//! - Boots an isolated real `owod` microkernel in a temporary `OWO_HOME` (`0700` layout).
//! - Connects real `owo-printd` (both the compiled binary and in-process `connect_and_run_*`).
//! - Verifies Control Parity across:
//!   1. `owo` CLI commands (`--discover`, `--state`, `owo print <action>`) and `owo-printd --doctor`,
//!   2. MCP tool registration (`owo mcp --list-tools` + stdio JSON-RPC) & `read_only`/`write`/`physical` risk tiers,
//!   3. Live `StateTable` updates via `state.publish` (initial + reactive telemetry + mutations),
//!   4. Real `owod` `stream.open` (`SCM_RIGHTS` `OWOR` RGBA8 SHM) frame delivery & `stream.close` teardown,
//!   5. Canonical `SCREAMING_SNAKE_CASE` error codes on malformed inputs with zero side effects.

use std::env;
use std::fs::{self, File, Permissions};
use std::io::{self, BufRead, BufReader, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Output, Stdio};
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use owo_printd::core::backend::{CameraFrameStream, PrinterBackend, ProgressCallback};
use owo_printd::core::domain::{
    AmsUnit, CameraFrame, CameraFrameFormat, FilamentTray, GcodeState, NozzleState, PrinterCommand,
    PrinterTelemetry, UploadTarget, UploadedProjectFile,
};
use owo_printd::core::error::PrintError;
use owo_printd::daemon::{
    CameraStreamProvider, ReconnectConfig, connect_and_run_with_shutdown_and_camera,
    read_json_frame, write_json_frame,
};
use owo_printd::models::ModelLibrary;
use owo_printd::service::{
    PRINT_SERVICE_ID, PRINT_STATUS_STATE_KEY, PRINT_TOOL_NAMES, PrintService, PrinterEntry,
};
use owo_printd::shm_camera::{
    OWOR_FORMAT_RGBA8, OWOR_HEADER_BYTES, OWOR_MAGIC, OWOR_VERSION, SHM_HEADER_BYTES,
    ShmCameraWriter, decode_owor_rgba8_frame,
};
use owo_printd::slicer::{
    ModelInfo, SliceOutput, SliceRequest, SlicedArchiveManifest, SlicerBackend, SlicerError,
    SlicerKind, SlicerProbe,
};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, Interest};
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch};
use tokio::time::{sleep, timeout};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);
const MAX_RECV_CMSG_FDS: usize = 8;

/// Resolved local `owod` and `owo` binaries discovered without personal/machine paths (`ADR-0002`).
#[derive(Debug, Clone)]
struct OwoBinaries {
    owod: PathBuf,
    owo: PathBuf,
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111) != 0
}

fn find_in_path(binary_name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(binary_name);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn candidate_bin_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));

    // Prefer sibling debug workspace builds first so unsigned `cargo test` peers and
    // `SCM_RIGHTS` SHM streams connect cleanly without Developer ID Team-ID rejection.
    for profile in ["debug", "release"] {
        for ancestor in manifest_dir.ancestors().skip(1).take(3) {
            for repo_name in ["owo-core-v2", "owo-core"] {
                dirs.push(ancestor.join(repo_name).join("target").join(profile));
            }
        }
    }

    if let Some(owo_home) = env::var_os("OWO_HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(owo_home).join("global/releases/current/bin"));
    }
    if let Some(home) = env::var_os("HOME").filter(|v| !v.is_empty()) {
        dirs.push(PathBuf::from(home).join(".owo/global/releases/current/bin"));
    }
    dirs
}

fn resolve_owod_and_owo_bins() -> Option<OwoBinaries> {
    let env_owod = env::var_os("OWOD_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    let env_owo = env::var_os("OWO_BIN")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    if let (Some(owod), Some(owo)) = (&env_owod, &env_owo)
        && is_executable_file(owod)
        && is_executable_file(owo)
    {
        return Some(OwoBinaries {
            owod: owod.clone(),
            owo: owo.clone(),
        });
    }

    if let Some(ref owod) = env_owod
        && is_executable_file(owod)
    {
        let sibling_owo = owod.parent().map(|p| p.join("owo"));
        if let Some(owo) = sibling_owo.filter(|p| is_executable_file(p)) {
            return Some(OwoBinaries {
                owod: owod.clone(),
                owo,
            });
        }
        if let Some(owo) = find_in_path("owo") {
            return Some(OwoBinaries {
                owod: owod.clone(),
                owo,
            });
        }
    }

    // Prefer matched pairs from the same build/release directory so peer auth modes align.
    for dir in candidate_bin_dirs() {
        let owod = dir.join("owod");
        let owo = dir.join("owo");
        if is_executable_file(&owod) && is_executable_file(&owo) {
            return Some(OwoBinaries { owod, owo });
        }
    }

    let owod = env_owod
        .filter(|p| is_executable_file(p))
        .or_else(|| find_in_path("owod"))?;
    let owo = env_owo
        .filter(|p| is_executable_file(p))
        .or_else(|| find_in_path("owo"))?;
    Some(OwoBinaries { owod, owo })
}

fn require_conformance_env_enabled() -> bool {
    env::var("OWO_REQUIRE_OWOD_CONFORMANCE")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn require_owod_and_owo_bins() -> TestResult<Option<OwoBinaries>> {
    if let Some(bins) = resolve_owod_and_owo_bins() {
        return Ok(Some(bins));
    }
    let msg = "owod/owo binaries not found (checked OWOD_BIN/OWO_BIN, sibling owo-core target/{debug,release}, $OWO_HOME/global/releases/current/bin, PATH)";
    if require_conformance_env_enabled() {
        return Err(msg.into());
    }
    eprintln!("SKIP owod_conformance: {msg}");
    Ok(None)
}

/// Isolated `OWO_HOME` rooted in `/tmp` to keep `owod.sock` well under macOS `SUN_LEN` (104 B).
struct TempOwoHome {
    root: PathBuf,
    sock: PathBuf,
}

impl TempOwoHome {
    fn new(label: &str) -> TestResult<Self> {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = PathBuf::from(format!("/tmp/owoc-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        for rel in [
            "",
            "global",
            "global/run",
            "global/run/shm",
            "global/db",
            "global/components",
            "products",
            "products/print",
        ] {
            let dir = if rel.is_empty() {
                root.clone()
            } else {
                root.join(rel)
            };
            fs::create_dir_all(&dir)?;
            fs::set_permissions(&dir, Permissions::from_mode(0o700))?;
        }
        let sock = root.join("global/run/owod.sock");
        Ok(Self { root, sock })
    }

    fn root(&self) -> &Path {
        &self.root
    }

    fn sock(&self) -> &Path {
        &self.sock
    }
}

impl Drop for TempOwoHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct ChildGuard {
    name: &'static str,
    child: Option<Child>,
}

impl ChildGuard {
    fn new(name: &'static str, child: Child) -> Self {
        Self {
            name,
            child: Some(child),
        }
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(None),
        }
    }

    fn take_stderr_lossy(&mut self) -> String {
        let Some(child) = self.child.as_mut() else {
            return String::new();
        };
        let Some(mut stderr) = child.stderr.take() else {
            return String::new();
        };
        let mut buf = Vec::new();
        let _ = io::Read::read_to_end(&mut stderr, &mut buf);
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn stop_gracefully(mut self) -> TestResult<ExitStatus> {
        let mut child = self
            .child
            .take()
            .ok_or_else(|| format!("{} already stopped", self.name))?;
        let pid = i32::try_from(child.id())?;
        // SAFETY: Sending SIGTERM to our own spawned child process PID.
        let rc = unsafe { libc::kill(pid, libc::SIGTERM) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::ESRCH) {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("kill(SIGTERM, {}) failed: {err}", self.name).into());
            }
        }
        let status = tokio::task::spawn_blocking(move || {
            for _ in 0..80 {
                if let Some(st) = child.try_wait()? {
                    return Ok::<_, io::Error>(st);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = child.kill();
            child.wait()
        })
        .await??;
        Ok(status)
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if let Ok(pid) = i32::try_from(child.id()) {
                // SAFETY: Sending SIGTERM to our own spawned child process PID during teardown.
                unsafe {
                    let _ = libc::kill(pid, libc::SIGTERM);
                }
            }
            for _ in 0..20 {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

async fn spawn_real_owod(bins: &OwoBinaries, owo_home: &TempOwoHome) -> TestResult<ChildGuard> {
    let child = Command::new(&bins.owod)
        .args(["serve", "--socket"])
        .arg(owo_home.sock())
        .env("OWO_HOME", owo_home.root())
        .env_remove("OWO_CTL_SOCK")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut guard = ChildGuard::new("owod", child);

    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(status) = guard.try_wait()? {
            let stderr = guard.take_stderr_lossy();
            return Err(format!("owod exited prematurely ({status}): {stderr}").into());
        }
        if StdUnixStream::connect(owo_home.sock()).is_ok() {
            return Ok(guard);
        }
        sleep(Duration::from_millis(25)).await;
    }

    let _ = guard.stop_gracefully().await;
    Err(format!(
        "timed out waiting for owod socket at {}",
        owo_home.sock().display()
    )
    .into())
}

async fn run_owo_cli(
    bins: &OwoBinaries,
    owo_home: &TempOwoHome,
    args: &[&str],
) -> TestResult<Output> {
    let owo_bin = bins.owo.clone();
    let home = owo_home.root().to_path_buf();
    let sock = owo_home.sock().to_path_buf();
    let owned_args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
    let out = tokio::task::spawn_blocking(move || {
        Command::new(owo_bin)
            .args(&owned_args)
            .env("OWO_HOME", home)
            .env("OWO_CTL_SOCK", sock)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
    })
    .await??;
    Ok(out)
}

async fn run_owo_cli_json(
    bins: &OwoBinaries,
    owo_home: &TempOwoHome,
    args: &[&str],
) -> TestResult<Value> {
    let out = run_owo_cli(bins, owo_home, args).await?;
    if !out.status.success() {
        return Err(format!(
            "owo {:?} failed ({}): stdout={} stderr={}",
            args,
            out.status,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
        .into());
    }
    let val: Value = serde_json::from_slice(&out.stdout).map_err(|err| {
        format!(
            "owo {:?} returned non-JSON stdout ({err}): {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })?;
    Ok(val)
}

async fn wait_for_print_service_online(
    bins: &OwoBinaries,
    owo_home: &TempOwoHome,
) -> TestResult<Value> {
    let deadline = Instant::now() + Duration::from_secs(6);
    let mut last_err = String::new();
    while Instant::now() < deadline {
        match run_owo_cli_json(bins, owo_home, &["--discover", PRINT_SERVICE_ID]).await {
            Ok(val) => {
                let has_print = val["services"]
                    .as_array()
                    .is_some_and(|arr| arr.iter().any(|s| s["service_id"] == json!(PRINT_SERVICE_ID)));
                if has_print {
                    return Ok(val);
                }
                last_err = format!("discover returned without print service: {val}");
            }
            Err(err) => {
                last_err = err.to_string();
            }
        }
        sleep(Duration::from_millis(50)).await;
    }
    Err(format!("timed out waiting for print service in owod: {last_err}").into())
}

async fn wait_for_state_predicate<F>(
    bins: &OwoBinaries,
    owo_home: &TempOwoHome,
    mut predicate: F,
) -> TestResult<Value>
where
    F: FnMut(&Value) -> bool,
{
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut last_seen = Value::Null;
    while Instant::now() < deadline {
        if let Ok(state_resp) =
            run_owo_cli_json(bins, owo_home, &["--state", PRINT_SERVICE_ID, PRINT_STATUS_STATE_KEY])
                .await
        {
            if let Some(entry) = state_resp["entries"].as_array().and_then(|arr| arr.first())
                && predicate(entry)
            {
                return Ok(state_resp);
            }
            last_seen = state_resp;
        }
        sleep(Duration::from_millis(40)).await;
    }
    Err(format!("timed out waiting for owod StateTable predicate; last={last_seen}").into())
}

/// Live stdio JSON-RPC 2.0 session against real `owo mcp`.
struct McpStdioSession {
    child: ChildGuard,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

impl McpStdioSession {
    fn spawn(bins: &OwoBinaries, owo_home: &TempOwoHome) -> TestResult<Self> {
        let mut child = Command::new(&bins.owo)
            .arg("mcp")
            .env("OWO_HOME", owo_home.root())
            .env("OWO_CTL_SOCK", owo_home.sock())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdin = child.stdin.take().ok_or("owo mcp missing stdin pipe")?;
        let stdout = child.stdout.take().ok_or("owo mcp missing stdout pipe")?;
        Ok(Self {
            child: ChildGuard::new("owo-mcp", child),
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 1,
        })
    }

    fn request(&mut self, method: &str, params: Value) -> TestResult<Value> {
        let id = self.next_id;
        self.next_id += 1;
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))?;
        writeln!(self.stdin, "{line}")?;
        self.stdin.flush()?;

        loop {
            let mut resp_line = String::new();
            let n = self.stdout.read_line(&mut resp_line)?;
            if n == 0 {
                let stderr = self.child.take_stderr_lossy();
                return Err(format!("owo mcp EOF waiting for '{method}' (id={id}): {stderr}").into());
            }
            let trimmed = resp_line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let parsed: Value = serde_json::from_str(trimmed)?;
            // Skip asynchronous notifications (e.g. `notifications/tools/list_changed`).
            if parsed.get("id").is_none() {
                continue;
            }
            if parsed.get("id") == Some(&json!(id)) {
                return Ok(parsed);
            }
        }
    }

    fn notify(&mut self, method: &str, params: Value) -> TestResult {
        let line = serde_json::to_string(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))?;
        writeln!(self.stdin, "{line}")?;
        self.stdin.flush()?;
        Ok(())
    }

    fn initialize(&mut self) -> TestResult<Value> {
        let resp = self.request(
            "initialize",
            json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {},
                "clientInfo": { "name": "owod-conformance-test", "version": "2.0.0" }
            }),
        )?;
        assert!(resp.get("error").is_none(), "MCP initialize failed: {resp}");
        self.notify("notifications/initialized", json!({}))?;
        Ok(resp)
    }

    fn call_tool(&mut self, name: &str, arguments: Value) -> TestResult<Value> {
        self.request(
            "tools/call",
            json!({
                "name": name,
                "arguments": arguments,
            }),
        )
    }
}

/// Extracts the structured JSON domain payload returned by `owo mcp` `tools/call`.
fn extract_mcp_tool_payload(resp: &Value) -> TestResult<Value> {
    if let Some(err) = resp.get("error") {
        return Err(format!("MCP JSON-RPC error: {err}").into());
    }
    let result = resp
        .get("result")
        .ok_or_else(|| format!("MCP response missing result: {resp}"))?;
    if result.get("isError") == Some(&Value::Bool(true)) {
        return Err(format!("MCP tool returned isError=true: {result}").into());
    }
    if let Some(structured) = result.get("structuredContent") {
        return Ok(structured.clone());
    }
    let text = result["content"]
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|item| item.get("text"))
        .and_then(Value::as_str)
        .ok_or_else(|| format!("MCP tool result missing text content: {result}"))?;
    let parsed: Value = serde_json::from_str(text)?;
    Ok(parsed)
}

fn assert_screaming_snake_case(code: &str) {
    assert!(
        !code.is_empty(),
        "error code must not be empty"
    );
    let bytes = code.as_bytes();
    assert!(
        bytes[0].is_ascii_uppercase(),
        "error code '{code}' must start with uppercase ASCII letter"
    );
    assert!(
        !code.ends_with('_') && !code.contains("__"),
        "error code '{code}' must be canonical SCREAMING_SNAKE_CASE"
    );
    assert!(
        bytes
            .iter()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b'_'),
        "error code '{code}' contains non-SCREAMING_SNAKE_CASE characters"
    );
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

fn try_recv_one_fd(sock_fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, OwnedFd)> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: buf.len(),
    };
    let fd_array_bytes = (MAX_RECV_CMSG_FDS * size_of::<RawFd>()) as libc::c_uint;
    // SAFETY: `CMSG_SPACE` is a pure size calculation.
    let cmsg_space = unsafe { libc::CMSG_SPACE(fd_array_bytes) } as usize;
    let mut cmsg_buf = vec![u64::MAX; cmsg_space.div_ceil(size_of::<u64>())];
    // SAFETY: `msghdr` is plain C POD valid when zeroed.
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
            "SCM_RIGHTS control message truncated",
        ));
    }
    if received_bytes == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "EOF waiting for SCM_RIGHTS FD",
        ));
    }
    if let Some(err) = cloexec_err {
        return Err(err);
    }
    if received_fds.len() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("expected exactly 1 SCM_RIGHTS FD, received {}", received_fds.len()),
        ));
    }
    let Some(fd) = received_fds.pop() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "missing SCM_RIGHTS FD",
        ));
    };
    Ok((received_bytes, fd))
}

async fn recv_one_fd_async(stream: &UnixStream, buf: &mut [u8]) -> TestResult<(usize, OwnedFd)> {
    loop {
        stream.readable().await?;
        match stream.try_io(Interest::READABLE, || {
            try_recv_one_fd(stream.as_raw_fd(), buf)
        }) {
            Ok(pair) => return Ok(pair),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err.into()),
        }
    }
}

/// Direct `AF_UNIX` `owo-ctl` v2 client against real `owod` for verifying wire-level
/// `CommandSpec` risk tiers, `SCREAMING_SNAKE_CASE` error objects, and `stream.open` `SCM_RIGHTS`.
struct OwodRawClient {
    stream: UnixStream,
    next_id: u64,
}

impl OwodRawClient {
    async fn connect(sock: &Path, client_label: &str) -> TestResult<Self> {
        let stream = UnixStream::connect(sock).await?;
        let mut client = Self { stream, next_id: 1 };
        let pid = std::process::id();
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let resp = client
            .request(
                "hello",
                json!({
                    "protocol": "owo-ctl",
                    "protocol_version": "2.0.0",
                    "min_protocol_version": "2.0.0",
                    "max_frame_bytes": 262_144,
                    "role": "client",
                    "client": {
                        "name": client_label,
                        "version": "2.0.0",
                        "pid": pid,
                        "instance_id": format!("{client_label}-{pid}-{seq}"),
                    },
                    "features": ["scm_rights"],
                    "capabilities": ["commands", "state.subscribe"],
                }),
            )
            .await?;
        if resp.get("ok") != Some(&Value::Bool(true)) {
            return Err(format!("owod hello rejected: {resp}").into());
        }
        Ok(client)
    }

    async fn request(&mut self, method: &str, params: Value) -> TestResult<Value> {
        let id = self.next_id;
        // Client request IDs must be strictly odd (1, 3, 5, ...) per owo-ctl v2.
        self.next_id += 2;
        write_json_frame(
            &mut self.stream,
            &json!({
                "type": "req",
                "id": id,
                "method": method,
                "params": params,
            }),
        )
        .await?;

        timeout(Duration::from_secs(5), async {
            loop {
                let frame = read_json_frame(&mut self.stream)
                    .await?
                    .ok_or("EOF waiting for owod response (if owod is a Developer ID signed release build, set OWOD_BIN/OWO_BIN to a debug owod/owo build)")?;
                match frame.get("type").and_then(Value::as_str) {
                    Some("ping") => {
                        let ts_ms = frame.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
                        write_json_frame(
                            &mut self.stream,
                            &json!({ "type": "pong", "ts_ms": ts_ms }),
                        )
                        .await?;
                    }
                    Some("res") if frame.get("id").and_then(Value::as_u64) == Some(id) => {
                        return Ok::<Value, Box<dyn std::error::Error + Send + Sync>>(frame);
                    }
                    _ => {}
                }
            }
        })
        .await?
    }

    async fn open_shm_stream(
        &mut self,
        service_id: &str,
        purpose: &str,
        max_bytes: usize,
    ) -> TestResult<(u32, OwnedFd)> {
        let resp = self
            .request(
                "stream.open",
                json!({
                    "service_id": service_id,
                    "purpose": purpose,
                    "transports": ["shm"],
                    "fd_kind": "shm",
                    "max_bytes": max_bytes,
                }),
            )
            .await?;
        if resp.get("ok") != Some(&Value::Bool(true)) {
            return Err(format!("stream.open failed: {resp}").into());
        }
        let result = &resp["result"];
        assert_eq!(result["transport"], json!("shm"));
        assert_eq!(result["fd_kind"], json!("shm"));
        let stream_id = u32::try_from(
            result["stream_id"]
                .as_u64()
                .ok_or("stream.open result missing stream_id")?,
        )?;

        let mut tag = [0u8; 4];
        let (n, fd) = timeout(Duration::from_secs(3), recv_one_fd_async(&self.stream, &mut tag))
            .await??;
        if n < 4 {
            // Drain any remaining tag bytes if delivered split after the 1-byte SCM_RIGHTS payload.
            self.stream.read_exact(&mut tag[n..]).await?;
        }
        assert_eq!(
            u32::from_be_bytes(tag),
            stream_id,
            "stream.open SCM_RIGHTS 4-byte BE tag must match stream_id"
        );
        Ok((stream_id, fd))
    }

    async fn close_stream(&mut self, stream_id: u32) -> TestResult {
        write_json_frame(
            &mut self.stream,
            &json!({
                "type": "notify",
                "method": "stream.close",
                "params": { "stream_id": stream_id },
            }),
        )
        .await?;
        Ok(())
    }
}

/// Pure Tier 5 parity comparator (`PROG-104`) verified with both positive and negative assertions.
fn assert_control_parity(
    label: &str,
    cli_payload: &Value,
    mcp_payload: &Value,
    expected_effects: usize,
    observed_effects: usize,
) -> Result<(), String> {
    if cli_payload != mcp_payload {
        return Err(format!(
            "parity mismatch on '{label}': cli={cli_payload} != mcp={mcp_payload}"
        ));
    }
    if expected_effects != observed_effects {
        return Err(format!(
            "effect-count mismatch on '{label}': expected {expected_effects}, observed {observed_effects}"
        ));
    }
    Ok(())
}

/// Deterministic mock printer backend for in-process `PrintService` parity & telemetry tests.
struct MockPrinterBackend {
    telem_tx: watch::Sender<Option<PrinterTelemetry>>,
    commands: Mutex<Vec<PrinterCommand>>,
    uploads: Mutex<Vec<String>>,
}

impl MockPrinterBackend {
    fn new(initial: PrinterTelemetry) -> Self {
        let (telem_tx, _) = watch::channel(Some(initial));
        Self {
            telem_tx,
            commands: Mutex::new(Vec::new()),
            uploads: Mutex::new(Vec::new()),
        }
    }

    fn push_telemetry(&self, telemetry: PrinterTelemetry) {
        let _ = self.telem_tx.send(Some(telemetry));
    }

    fn recorded_commands(&self) -> Vec<PrinterCommand> {
        self.commands.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn recorded_uploads(&self) -> Vec<String> {
        self.uploads.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl PrinterBackend for MockPrinterBackend {
    async fn connect(&self) -> Result<(), PrintError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), PrintError> {
        Ok(())
    }

    fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
        self.telem_tx.subscribe()
    }

    async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError> {
        if let Ok(mut guard) = self.commands.lock() {
            guard.push(cmd.clone());
        }
        let mut next = self.telem_tx.borrow().clone().unwrap_or_default();
        match cmd {
            PrinterCommand::StartProjectFile(req) => {
                next.gcode_state = GcodeState::Running;
                next.subtask_name = Some(req.file);
                next.print_percent = Some(1);
            }
            PrinterCommand::Pause => {
                next.gcode_state = GcodeState::Pause;
            }
            PrinterCommand::Resume => {
                next.gcode_state = GcodeState::Running;
            }
            PrinterCommand::Stop => {
                next.gcode_state = GcodeState::Idle;
                next.subtask_name = None;
                next.print_percent = None;
            }
            _ => {}
        }
        let _ = self.telem_tx.send(Some(next));
        Ok(())
    }

    async fn upload_3mf(
        &self,
        _file: File,
        target: UploadTarget,
        _plate_index: u32,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        on_progress(128, 128);
        if let Ok(mut guard) = self.uploads.lock() {
            guard.push(target.remote_filename.clone());
        }
        Ok(UploadedProjectFile {
            remote_path: format!("/{}", target.remote_filename),
            project_url: format!("file:///mnt/sdcard/{}", target.remote_filename),
            bytes_written: 128,
            sha256_hex: "0".repeat(64),
        })
    }

    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
        let (_tx, rx) = mpsc::channel(1);
        Ok(rx)
    }
}

struct MockSlicer;

impl SlicerBackend for MockSlicer {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        Ok(SlicerProbe {
            kind: SlicerKind::OrcaSlicer,
            binary_path: PathBuf::from("/usr/local/bin/mock-slicer"),
            version: "2.3.0-mock".to_owned(),
        })
    }

    fn inspect_model(&self, model_path: &Path) -> Result<ModelInfo, SlicerError> {
        Ok(ModelInfo {
            input_path: model_path.to_path_buf(),
            raw_output: "ok".to_owned(),
            ..ModelInfo::default()
        })
    }

    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        let file = File::create(&request.output_path)?;
        let mut writer = zip::ZipWriter::new(file);
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer
            .start_file("Metadata/plate_1.gcode", opts)
            .map_err(|e| SlicerError::Io(io::Error::other(e.to_string())))?;
        Write::write_all(
            &mut writer,
            b"; conformance benchy\nM1002 gcode_claim_action : 2\nM104 S220\nM140 S60\nG1 X10 Y10\n",
        )?;
        writer
            .finish()
            .map_err(|e| SlicerError::Io(io::Error::other(e.to_string())))?;
        Ok(SliceOutput {
            output_path: request.output_path.clone(),
            manifest: SlicedArchiveManifest {
                plates: Vec::new(),
                project_settings: None,
                client_type: None,
                client_version: None,
                model_extruder_bindings: Vec::new(),
                total_prediction_secs: 1200,
                total_weight_grams: 14.5,
            },
            duration_ms: 10,
            slicer_kind: SlicerKind::OrcaSlicer,
        })
    }
}

fn sample_telemetry() -> PrinterTelemetry {
    PrinterTelemetry {
        gcode_state: GcodeState::Idle,
        bed_temp_c: Some(25.0),
        nozzles: vec![NozzleState {
            index: 0,
            temp_c: 26.0,
            target_temp_c: 0.0,
            nozzle_type: "hardened_steel".to_owned(),
            nozzle_diameter_mm: 0.4,
            is_active: true,
        }],
        ams_units: vec![AmsUnit {
            id: 0,
            humidity_level: Some(2),
            temp_c: Some(25.0),
            trays: vec![
                FilamentTray {
                    id: 0,
                    material: Some("PLA".to_owned()),
                    color_rgba: Some("00AE42FF".to_owned()),
                    remain_percent: Some(90),
                    nozzle_temp_min_c: Some(190),
                    nozzle_temp_max_c: Some(230),
                    bed_temp_c: Some(60),
                    tag_uid: None,
                },
                FilamentTray {
                    id: 1,
                    material: Some("PLA".to_owned()),
                    color_rgba: Some("C12E1FFF".to_owned()),
                    remain_percent: Some(50),
                    nozzle_temp_min_c: Some(190),
                    nozzle_temp_max_c: Some(230),
                    bed_temp_c: Some(60),
                    tag_uid: None,
                },
            ],
        }],
        ..PrinterTelemetry::default()
    }
}

struct SyntheticRgbaCameraProvider {
    width: u32,
    height: u32,
    stream_dropped: Arc<AtomicBool>,
}

impl SyntheticRgbaCameraProvider {
    fn new(width: u32, height: u32) -> Self {
        Self {
            width,
            height,
            stream_dropped: Arc::new(AtomicBool::new(false)),
        }
    }
}

#[async_trait]
impl CameraStreamProvider for SyntheticRgbaCameraProvider {
    async fn start_camera_stream(
        &self,
        _printer_id: Option<&str>,
    ) -> Result<CameraFrameStream, PrintError> {
        let (tx, rx) = mpsc::channel(4);
        let width = self.width;
        let height = self.height;
        let dropped = Arc::clone(&self.stream_dropped);
        tokio::spawn(async move {
            let byte_len = (width as usize) * (height as usize) * 4;
            for idx in 1u64..=1_000 {
                let fill = (idx % 250) as u8 + 1;
                let mut rgba = vec![fill; byte_len];
                rgba[0] = 0xDE;
                rgba[1] = 0xAD;
                rgba[2] = fill;
                rgba[3] = 0xFF;
                let frame = CameraFrame {
                    format: CameraFrameFormat::Rgba,
                    bytes: rgba,
                    timestamp_ms: 20_000 + idx,
                    width: Some(width),
                    height: Some(height),
                };
                if tx.send(Ok(frame)).await.is_err() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
            dropped.store(true, Ordering::Release);
        });
        Ok(rx)
    }
}

fn create_fake_slicer_bin(dir: &Path) -> TestResult<PathBuf> {
    let bin = dir.join("mock-OrcaSlicer");
    fs::write(&bin, "#!/bin/sh\necho 'OrcaSlicer 2.3.0-conformance'\n")?;
    fs::set_permissions(&bin, Permissions::from_mode(0o700))?;
    Ok(bin)
}

fn read_raw_owor_from_shm_file(shm_fd: RawFd, total_len: usize) -> TestResult<(u64, Vec<u8>)> {
    let mut raw = vec![0u8; total_len];
    for _ in 0..32 {
        // SAFETY: `pread` reads without mutating the file offset into valid `raw` storage.
        let n = unsafe {
            libc::pread(
                shm_fd,
                raw.as_mut_ptr().cast::<libc::c_void>(),
                total_len,
                0,
            )
        };
        if n < SHM_HEADER_BYTES as isize {
            return Err(format!("pread returned {n}").into());
        }
        let seq1 = u64::from_ne_bytes(raw[0..8].try_into()?);
        if seq1 == 0 || (seq1 & 1) == 1 {
            std::thread::yield_now();
            continue;
        }
        let payload_len = u32::from_ne_bytes(raw[8..12].try_into()?) as usize;
        let end = SHM_HEADER_BYTES.saturating_add(payload_len);
        if end > raw.len() {
            std::thread::yield_now();
            continue;
        }
        let payload = raw[SHM_HEADER_BYTES..end].to_vec();
        let mut seq2_buf = [0u8; 8];
        // SAFETY: `pread` reads the 8-byte seqlock counter at offset 0.
        let n2 = unsafe {
            libc::pread(
                shm_fd,
                seq2_buf.as_mut_ptr().cast::<libc::c_void>(),
                seq2_buf.len(),
                0,
            )
        };
        if n2 == 8 && u64::from_ne_bytes(seq2_buf) == seq1 {
            return Ok((seq1, payload));
        }
        std::thread::yield_now();
    }
    Err("seqlock did not stabilize during raw OWOR SHM read".into())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tier5_real_printd_binary_conformance_cli_mcp_doctor_state_and_errors() -> TestResult {
    let Some(bins) = require_owod_and_owo_bins()? else {
        return Ok(());
    };
    let owo_home = TempOwoHome::new("bin")?;
    let fake_slicer = create_fake_slicer_bin(owo_home.root())?;
    let owod = spawn_real_owod(&bins, &owo_home).await?;

    let printd_bin = env!("CARGO_BIN_EXE_owo-printd");
    let printd = ChildGuard::new(
        "owo-printd",
        Command::new(printd_bin)
            .args(["--socket", "${OWO_HOME}/global/run/owod.sock"])
            .env("OWO_HOME", owo_home.root())
            .env("OWO_PRINT_SLICER_BIN", &fake_slicer)
            .env_remove("OWO_CTL_SOCK")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );

    // 1. CLI discovery (`owo --discover print`) confirms all 13 lean print actions are live.
    let discovered = wait_for_print_service_online(&bins, &owo_home).await?;
    let svc = discovered["services"]
        .as_array()
        .and_then(|arr| arr.iter().find(|s| s["service_id"] == json!(PRINT_SERVICE_ID)))
        .ok_or("discover response missing print service")?;
    let actions = svc["actions"]
        .as_array()
        .ok_or("print service missing actions array")?;
    assert_eq!(actions.len(), PRINT_TOOL_NAMES.len());

    // 2. Direct `service.discover` on real `owod` verifies risk_tier (read_only / write / physical),
    //    requires_approval, and SurfaceSpec { surface: "print", path: "view" }.
    let mut raw_client = OwodRawClient::connect(owo_home.sock(), "conformance-inspect").await?;
    let wire_disc = raw_client
        .request("service.discover", json!({ "service_id": PRINT_SERVICE_ID }))
        .await?;
    assert_eq!(wire_disc["ok"], json!(true));
    let products = wire_disc["result"]["products"]
        .as_array()
        .ok_or("service.discover missing products")?;
    let print_prod = products
        .iter()
        .find(|p| p["service_id"] == json!(PRINT_SERVICE_ID))
        .ok_or("service.discover missing print product")?;
    assert_eq!(print_prod["online"], json!(true));

    let wire_cmds = print_prod["abilities"]["commands"]
        .as_array()
        .ok_or("missing abilities.commands")?;
    assert_eq!(wire_cmds.len(), PRINT_TOOL_NAMES.len());
    let wire_names: Vec<&str> = wire_cmds.iter().filter_map(|c| c["name"].as_str()).collect();
    assert_eq!(wire_names, PRINT_TOOL_NAMES);
    for cmd in wire_cmds {
        let name = cmd["name"].as_str().ok_or("command missing name")?;
        let risk = cmd["risk_tier"].as_str().ok_or("command missing risk_tier")?;
        let approval = cmd["requires_approval"].as_bool().unwrap_or(false);
        if matches!(
            name,
            "print.list_printers"
                | "print.get_status"
                | "print.get_camera_frame"
                | "print.list_models"
                | "print.list_profiles"
        ) {
            assert_eq!(risk, "read_only", "{name} must be read_only");
            assert!(!approval, "{name} must not require approval");
        } else if matches!(name, "print.start_job" | "print.cancel_job") {
            assert_eq!(risk, "physical", "{name} must be physical");
            assert!(approval, "{name} must advertise requires_approval=true");
        } else if name == "print.set_temperatures" {
            assert_eq!(risk, "physical", "{name} must be physical");
            assert!(!approval, "{name} must not require approval");
        } else {
            assert_eq!(risk, "write", "{name} must be write");
            assert!(!approval, "{name} must not require approval");
        }
    }
    let surfaces = print_prod["abilities"]["surfaces"]
        .as_array()
        .ok_or("missing abilities.surfaces")?;
    assert_eq!(surfaces.len(), 1);
    assert_eq!(surfaces[0]["surface"], json!("print"));
    assert_eq!(surfaces[0]["path"], json!("view"));

    // 3. Real `owo` CLI commands against real `owod` + real `owo-printd`.
    let cli_models =
        run_owo_cli_json(&bins, &owo_home, &["print", "list_models", "--query", "benchy"]).await?;
    assert_eq!(cli_models["models"][0]["name"], json!("3DBenchy.stl"));

    let cli_printers = run_owo_cli_json(&bins, &owo_home, &["print", "list_printers"]).await?;
    assert_eq!(cli_printers["printers"], json!([]));

    let cli_profiles = run_owo_cli_json(&bins, &owo_home, &["print", "list_profiles"]).await?;
    assert_eq!(
        cli_profiles["profiles"],
        json!([
            "filament/owo-pla-h2c.json",
            "machine/owo-h2c-0.4.json",
            "process/owo-0.20mm-standard-h2c.json"
        ])
    );

    // 4. Real `--doctor --json` against the live real `owod` socket.
    let doctor_out = Command::new(printd_bin)
        .args([
            "--socket",
            "${OWO_HOME}/global/run/owod.sock",
            "--doctor",
            "--json",
        ])
        .env("OWO_HOME", owo_home.root())
        .env("OWO_PRINT_SLICER_BIN", &fake_slicer)
        .output()?;
    assert!(
        doctor_out.status.success(),
        "owo-printd --doctor failed: stdout={} stderr={}",
        String::from_utf8_lossy(&doctor_out.stdout),
        String::from_utf8_lossy(&doctor_out.stderr)
    );
    let doctor_json: Value = serde_json::from_slice(&doctor_out.stdout)?;
    assert_eq!(doctor_json["ok"], json!(true));
    let doctor_checks = doctor_json["checks"]
        .as_array()
        .ok_or("doctor report missing checks")?;
    for required_pass in ["owod_socket", "slicer", "models_dir", "h2c_presets"] {
        let status = doctor_checks
            .iter()
            .find(|c| c["id"] == json!(required_pass))
            .and_then(|c| c["status"].as_str());
        assert_eq!(
            status,
            Some("pass"),
            "doctor check '{required_pass}' did not pass: {doctor_json}"
        );
    }

    // 5. Live `StateTable` verification via `owo --state print print.status`.
    let cli_state = wait_for_state_predicate(&bins, &owo_home, |entry| {
        entry["service_id"] == json!(PRINT_SERVICE_ID)
            && entry["key"] == json!(PRINT_STATUS_STATE_KEY)
            && entry["payload"]["state"] == json!("offline")
    })
    .await?;
    let state_entry = &cli_state["entries"][0];
    assert!(state_entry["updated_at_unix_ms"].as_u64().unwrap_or(0) > 0);

    // 6. MCP tool catalog (`owo mcp --list-tools`) + live stdio JSON-RPC parity (`owo mcp`).
    let mcp_catalog = run_owo_cli_json(&bins, &owo_home, &["mcp", "--list-tools"]).await?;
    let catalog_tools = mcp_catalog["tools"]
        .as_array()
        .ok_or("owo mcp --list-tools missing tools")?;
    for tool_name in PRINT_TOOL_NAMES {
        let mcp_name = format!("owo_{}", tool_name.replace('.', "_"));
        let entry = catalog_tools
            .iter()
            .find(|t| t["name"] == json!(mcp_name))
            .ok_or_else(|| format!("MCP catalog missing '{mcp_name}'"))?;
        assert_eq!(entry["inputSchema"]["type"], json!("object"));
        let desc = entry["description"].as_str().unwrap_or("");
        assert!(
            !desc.starts_with("[untrusted plugin"),
            "first-party print tool '{mcp_name}' must not be prefixed untrusted: {desc}"
        );
    }

    let mut mcp = McpStdioSession::spawn(&bins, &owo_home)?;
    let _init = mcp.initialize()?;
    let tools_list = mcp.request("tools/list", json!({}))?;
    let listed = tools_list["result"]["tools"]
        .as_array()
        .ok_or("MCP tools/list missing result.tools")?;
    for tool_name in PRINT_TOOL_NAMES {
        let mcp_name = format!("owo_{}", tool_name.replace('.', "_"));
        assert!(
            listed.iter().any(|t| t["name"] == json!(mcp_name)),
            "MCP stdio tools/list missing '{mcp_name}'"
        );
    }

    let mcp_printers =
        extract_mcp_tool_payload(&mcp.call_tool("owo_print_list_printers", json!({}))?)?;
    assert_control_parity("print.list_printers", &cli_printers, &mcp_printers, 0, 0)?;

    let mcp_models =
        extract_mcp_tool_payload(&mcp.call_tool("owo_print_list_models", json!({ "query": "benchy" }))?)?;
    assert_control_parity("print.list_models", &cli_models, &mcp_models, 0, 0)?;

    let mcp_profiles =
        extract_mcp_tool_payload(&mcp.call_tool("owo_print_list_profiles", json!({}))?)?;
    assert_control_parity("print.list_profiles", &cli_profiles, &mcp_profiles, 0, 0)?;

    let mcp_state = extract_mcp_tool_payload(&mcp.call_tool(
        "owo_state",
        json!({ "service_id": PRINT_SERVICE_ID, "key": PRINT_STATUS_STATE_KEY }),
    )?)?;
    assert_control_parity(
        "state.get(print.status)",
        &cli_state["entries"][0]["payload"],
        &mcp_state["entries"][0]["payload"],
        0,
        0,
    )?;

    // 7. Malformed inputs across direct `owod` RPC, CLI, and MCP -> SCREAMING_SNAKE_CASE errors.
    for (action, arguments, expected_code) in [
        ("slice", json!({}), "INVALID_PARAMS"),
        (
            "slice",
            json!({ "model": "benchy", "output_path": "../escape.gcode.3mf" }),
            "INVALID_PARAMS",
        ),
        ("no_such_action", json!({}), "METHOD_NOT_FOUND"),
        (
            "get_status",
            json!({ "printer_id": "nonexistent-printer" }),
            "UNAVAILABLE",
        ),
        ("set_speed", json!({ "speed": "warp9" }), "UNAVAILABLE"),
    ] {
        let err_resp = raw_client
            .request(
                "service.call",
                json!({
                    "service_id": PRINT_SERVICE_ID,
                    "action": action,
                    "arguments": arguments,
                }),
            )
            .await?;
        assert_eq!(
            err_resp["ok"],
            json!(false),
            "expected failure for {action}: {err_resp}"
        );
        let code = err_resp["error"]["code"]
            .as_str()
            .ok_or_else(|| format!("missing error.code for {action}: {err_resp}"))?;
        assert_screaming_snake_case(code);
        assert_eq!(
            code, expected_code,
            "unexpected error code for {action}: {err_resp}"
        );
    }

    let cli_bad_slice = run_owo_cli(&bins, &owo_home, &["print", "slice"]).await?;
    assert!(
        !cli_bad_slice.status.success(),
        "CLI slice without --model must exit nonzero"
    );

    let mcp_bad_slice = mcp.call_tool("owo_print_slice", json!({}))?;
    assert_eq!(
        mcp_bad_slice["result"]["isError"],
        json!(true),
        "MCP slice without model must return isError=true: {mcp_bad_slice}"
    );
    let mcp_unknown = mcp.call_tool("owo_print_no_such_tool", json!({}))?;
    assert_eq!(
        mcp_unknown["error"]["code"],
        json!(-32602),
        "MCP unknown tool must fail with JSON-RPC -32602: {mcp_unknown}"
    );

    // 8. Graceful SIGTERM exit of real `owo-printd` and clean `owod` teardown.
    drop(mcp);
    drop(raw_client);
    let printd_status = printd.stop_gracefully().await?;
    assert!(
        printd_status.success(),
        "real owo-printd must exit cleanly (0) on SIGTERM, got: {printd_status}"
    );
    let _ = owod.stop_gracefully().await?;

    // 9. Unavailable control plane (`PROG-104`): once `owod` stops, clients fail closed
    //    without bypassing the control plane and `--doctor --json` reports the outage.
    let cli_outage = run_owo_cli(&bins, &owo_home, &["print", "list_printers"]).await?;
    assert!(
        !cli_outage.status.success(),
        "owo CLI must fail closed when owod is unavailable"
    );
    let doctor_outage = Command::new(printd_bin)
        .args([
            "--socket",
            "${OWO_HOME}/global/run/owod.sock",
            "--doctor",
            "--json",
        ])
        .env("OWO_HOME", owo_home.root())
        .env("OWO_PRINT_SLICER_BIN", &fake_slicer)
        .output()?;
    assert!(
        !doctor_outage.status.success(),
        "owo-printd --doctor must exit nonzero when owod socket is unavailable"
    );
    let doctor_outage_json: Value = serde_json::from_slice(&doctor_outage.stdout)?;
    assert_eq!(doctor_outage_json["ok"], json!(false));
    let sock_status = doctor_outage_json["checks"]
        .as_array()
        .and_then(|arr| arr.iter().find(|c| c["id"] == json!("owod_socket")))
        .and_then(|c| c["status"].as_str());
    assert_eq!(
        sock_status,
        Some("fail"),
        "doctor owod_socket check must fail during outage: {doctor_outage_json}"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tier5_control_parity_cli_mcp_live_state_and_mutations() -> TestResult {
    let Some(bins) = require_owod_and_owo_bins()? else {
        return Ok(());
    };
    let owo_home = TempOwoHome::new("parity")?;
    let owod = spawn_real_owod(&bins, &owo_home).await?;

    let models = ModelLibrary::open(owo_home.root().join("products/print/models"))?;
    let printer = Arc::new(MockPrinterBackend::new(sample_telemetry()));
    let mut svc = PrintService::new(models);
    svc.register_printer(PrinterEntry {
        id: "h2c-lab".to_owned(),
        name: "Bambu H2C".to_owned(),
        model: "h2c".to_owned(),
        backend: Arc::clone(&printer) as Arc<dyn PrinterBackend>,
    });
    svc.set_profiles_dir(owo_home.root().join("products/print/profiles/h2c"));
    svc.set_slicer(Arc::new(MockSlicer));
    let svc = Arc::new(svc);

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let daemon_task = tokio::spawn({
        let sock = owo_home.sock().to_path_buf();
        let svc = Arc::clone(&svc);
        async move {
            connect_and_run_with_shutdown_and_camera(
                &sock,
                svc,
                None,
                ReconnectConfig {
                    initial_backoff: Duration::from_millis(25),
                    max_backoff: Duration::from_millis(100),
                },
                shutdown_rx,
            )
            .await
        }
    });

    let _ = wait_for_print_service_online(&bins, &owo_home).await?;
    let mut mcp = McpStdioSession::spawn(&bins, &owo_home)?;
    let _ = mcp.initialize()?;

    // 1. Read-only parity (`list_printers`, `get_status`, `get_camera_frame`): identical CLI & MCP results, 0 backend effects.
    let cli_printers = run_owo_cli_json(&bins, &owo_home, &["print", "list_printers"]).await?;
    let mcp_printers =
        extract_mcp_tool_payload(&mcp.call_tool("owo_print_list_printers", json!({}))?)?;
    assert_control_parity(
        "print.list_printers",
        &cli_printers,
        &mcp_printers,
        0,
        printer.recorded_commands().len() + printer.recorded_uploads().len(),
    )?;

    let cli_status = run_owo_cli_json(&bins, &owo_home, &["print", "get_status"]).await?;
    let mcp_status = extract_mcp_tool_payload(&mcp.call_tool("owo_print_get_status", json!({}))?)?;
    assert_control_parity(
        "print.get_status",
        &cli_status,
        &mcp_status,
        0,
        printer.recorded_commands().len() + printer.recorded_uploads().len(),
    )?;
    assert_eq!(cli_status["device_id"], json!("h2c-lab"));
    assert_eq!(cli_status["state"], json!("idle"));

    let cli_cam = run_owo_cli_json(&bins, &owo_home, &["print", "get_camera_frame"]).await?;
    let mcp_cam =
        extract_mcp_tool_payload(&mcp.call_tool("owo_print_get_camera_frame", json!({}))?)?;
    assert_control_parity(
        "print.get_camera_frame",
        &cli_cam,
        &mcp_cam,
        0,
        printer.recorded_commands().len() + printer.recorded_uploads().len(),
    )?;
    assert_eq!(cli_cam["printer_id"], json!("h2c-lab"));
    assert_eq!(cli_cam["available"], json!(false));

    // 2. Negative comparator check (`PROG-104`): divergent observation MUST fail comparison.
    let mut forged = mcp_status.clone();
    forged["state"] = json!("printing");
    assert!(
        assert_control_parity("divergent-payload", &cli_status, &forged, 0, 0).is_err(),
        "parity comparator must reject divergent payloads"
    );
    assert!(
        assert_control_parity("divergent-effects", &cli_status, &mcp_status, 0, 1).is_err(),
        "parity comparator must reject divergent effect counts"
    );

    // 3. Slice green Benchy via real `owo` CLI -> AMS 0 slot 0.
    let sliced_out = owo_home.root().join("benchy_green.gcode.3mf");
    let sliced_out_str = sliced_out
        .to_str()
        .ok_or("non-utf8 temp path")?
        .to_owned();
    let slice_res = run_owo_cli_json(
        &bins,
        &owo_home,
        &[
            "print",
            "slice",
            "--model",
            "benchy",
            "--color",
            "green",
            "--material",
            "PLA",
            "--output_path",
            &sliced_out_str,
        ],
    )
    .await?;
    assert_eq!(slice_res["matched_tray"]["ams_id"], json!(0));
    assert_eq!(slice_res["matched_tray"]["slot_id"], json!(0));
    let sliced_file = slice_res["output_path"]
        .as_str()
        .ok_or("slice missing output_path")?
        .to_owned();

    // 4. Start job via MCP (`owo_print_start_job`) -> 1 upload + 1 StartProjectFile -> live StateTable = printing.
    let start_res = extract_mcp_tool_payload(&mcp.call_tool(
        "owo_print_start_job",
        json!({
            "file": sliced_file,
            "plate_index": 1,
            "ams_id": 0,
            "slot_id": 0,
        }),
    )?)?;
    assert_eq!(start_res["status"], json!("started"));
    assert_eq!(printer.recorded_uploads(), vec!["benchy_green.gcode.3mf"]);
    assert_eq!(printer.recorded_commands().len(), 1);
    assert!(matches!(
        printer.recorded_commands()[0],
        PrinterCommand::StartProjectFile(_)
    ));

    let cli_printing = wait_for_state_predicate(&bins, &owo_home, |entry| {
        entry["payload"]["state"] == json!("printing")
    })
    .await?;
    let mcp_printing = extract_mcp_tool_payload(&mcp.call_tool(
        "owo_state",
        json!({ "service_id": PRINT_SERVICE_ID, "key": PRINT_STATUS_STATE_KEY }),
    )?)?;
    assert_control_parity(
        "state.after_start",
        &cli_printing["entries"][0]["payload"],
        &mcp_printing["entries"][0]["payload"],
        1,
        printer.recorded_commands().len(),
    )?;

    // 5. Pause via CLI -> live StateTable = paused; Resume via MCP -> live StateTable = printing.
    let pause_res = run_owo_cli_json(&bins, &owo_home, &["print", "pause_job"]).await?;
    assert_eq!(pause_res["status"], json!("paused"));
    let _ = wait_for_state_predicate(&bins, &owo_home, |entry| {
        entry["payload"]["state"] == json!("paused")
    })
    .await?;

    let resume_res =
        extract_mcp_tool_payload(&mcp.call_tool("owo_print_resume_job", json!({}))?)?;
    assert_eq!(resume_res["status"], json!("resumed"));
    let _ = wait_for_state_predicate(&bins, &owo_home, |entry| {
        entry["payload"]["state"] == json!("printing")
    })
    .await?;

    // 6. Reactive out-of-band printer telemetry push -> live StateTable updates in real `owod`.
    let mut live_telem = sample_telemetry();
    live_telem.gcode_state = GcodeState::Running;
    live_telem.print_percent = Some(77);
    live_telem.layer_num = Some(150);
    live_telem.total_layer_num = Some(200);
    printer.push_telemetry(live_telem);

    let cli_progress = wait_for_state_predicate(&bins, &owo_home, |entry| {
        entry["payload"]["progress_pct"] == json!(77)
            && entry["payload"]["layer_current"] == json!(150)
    })
    .await?;
    let mcp_progress = extract_mcp_tool_payload(&mcp.call_tool(
        "owo_state",
        json!({ "service_id": PRINT_SERVICE_ID, "key": PRINT_STATUS_STATE_KEY }),
    )?)?;
    assert_control_parity(
        "state.reactive_telemetry",
        &cli_progress["entries"][0]["payload"],
        &mcp_progress["entries"][0]["payload"],
        3,
        printer.recorded_commands().len(),
    )?;

    // 7. Cancel via CLI -> 4th command (Stop), live StateTable returns to idle.
    let cancel_res = run_owo_cli_json(&bins, &owo_home, &["print", "cancel_job"]).await?;
    assert_eq!(cancel_res["status"], json!("cancelled"));
    let _ = wait_for_state_predicate(&bins, &owo_home, |entry| {
        entry["payload"]["state"] == json!("idle")
    })
    .await?;
    assert_eq!(printer.recorded_commands().len(), 4);
    assert_eq!(printer.recorded_commands()[3], PrinterCommand::Stop);

    // 8. Additional mutation parity (`set_temperatures`, `set_speed`, `control_aux`):
    //    matching CLI and MCP payloads with exactly +1 backend command per call.
    let cli_temp =
        run_owo_cli_json(&bins, &owo_home, &["print", "set_temperatures", "--bed_c", "60"])
            .await?;
    let mcp_temp = extract_mcp_tool_payload(
        &mcp.call_tool("owo_print_set_temperatures", json!({ "bed_c": 60 }))?,
    )?;
    assert_control_parity(
        "print.set_temperatures",
        &cli_temp,
        &mcp_temp,
        6,
        printer.recorded_commands().len(),
    )?;

    let cli_speed =
        run_owo_cli_json(&bins, &owo_home, &["print", "set_speed", "--speed", "sport"]).await?;
    let mcp_speed = extract_mcp_tool_payload(
        &mcp.call_tool("owo_print_set_speed", json!({ "speed": "sport" }))?,
    )?;
    assert_control_parity(
        "print.set_speed",
        &cli_speed,
        &mcp_speed,
        8,
        printer.recorded_commands().len(),
    )?;

    let cli_aux = run_owo_cli_json(
        &bins,
        &owo_home,
        &["print", "control_aux", "--chamber_light", "on"],
    )
    .await?;
    let mcp_aux = extract_mcp_tool_payload(
        &mcp.call_tool("owo_print_control_aux", json!({ "chamber_light": "on" }))?,
    )?;
    assert_control_parity(
        "print.control_aux",
        &cli_aux,
        &mcp_aux,
        10,
        printer.recorded_commands().len(),
    )?;

    // 9. Rejected malformed mutations across direct `owod` RPC, CLI, and MCP return canonical
    //    `SCREAMING_SNAKE_CASE` error codes and leave owner effect count unchanged.
    let cmds_before_reject = printer.recorded_commands().len();
    let mut raw_client = OwodRawClient::connect(owo_home.sock(), "parity-errors").await?;
    for (action, arguments, expected_code) in [
        ("set_speed", json!({ "speed": "warp9" }), "INVALID_PARAMS"),
        (
            "start_job",
            json!({ "file": "../escape.gcode.3mf" }),
            "INVALID_PARAMS",
        ),
        (
            "set_temperatures",
            json!({ "nozzle_c": 999 }),
            "INVALID_PARAMS",
        ),
        ("control_aux", json!({}), "INVALID_PARAMS"),
        ("no_such_action", json!({}), "METHOD_NOT_FOUND"),
        (
            "get_status",
            json!({ "printer_id": "nonexistent-printer" }),
            "UNAVAILABLE",
        ),
    ] {
        let err_resp = raw_client
            .request(
                "service.call",
                json!({
                    "service_id": PRINT_SERVICE_ID,
                    "action": action,
                    "arguments": arguments,
                }),
            )
            .await?;
        assert_eq!(
            err_resp["ok"],
            json!(false),
            "expected failure for {action}: {err_resp}"
        );
        let code = err_resp["error"]["code"]
            .as_str()
            .ok_or_else(|| format!("missing error.code for {action}: {err_resp}"))?;
        assert_screaming_snake_case(code);
        assert_eq!(
            code, expected_code,
            "unexpected error code for {action}: {err_resp}"
        );
    }

    let cli_overtemp = run_owo_cli(
        &bins,
        &owo_home,
        &["print", "set_temperatures", "--nozzle_c", "999"],
    )
    .await?;
    assert!(!cli_overtemp.status.success());

    let mcp_overtemp =
        mcp.call_tool("owo_print_set_temperatures", json!({ "nozzle_c": 999 }))?;
    assert_eq!(mcp_overtemp["result"]["isError"], json!(true));

    let cli_bad_speed =
        run_owo_cli(&bins, &owo_home, &["print", "set_speed", "--speed", "warp9"]).await?;
    assert!(!cli_bad_speed.status.success());

    let mcp_bad_speed = mcp.call_tool("owo_print_set_speed", json!({ "speed": "warp9" }))?;
    assert_eq!(mcp_bad_speed["result"]["isError"], json!(true));

    assert_eq!(
        printer.recorded_commands().len(),
        cmds_before_reject,
        "rejected malformed calls must produce zero backend commands"
    );

    drop(raw_client);
    drop(mcp);
    let _ = shutdown_tx.send(true);
    timeout(Duration::from_secs(3), daemon_task).await???;
    let _ = owod.stop_gracefully().await?;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tier5_real_owod_stream_open_shm_camera_delivery_and_close() -> TestResult {
    let Some(bins) = require_owod_and_owo_bins()? else {
        return Ok(());
    };
    let owo_home = TempOwoHome::new("shm")?;
    let owod = spawn_real_owod(&bins, &owo_home).await?;

    let models = ModelLibrary::open(owo_home.root().join("products/print/models"))?;
    let svc = Arc::new(PrintService::new(models));
    let provider = Arc::new(SyntheticRgbaCameraProvider::new(64, 32));

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let daemon_task = tokio::spawn({
        let sock = owo_home.sock().to_path_buf();
        let svc = Arc::clone(&svc);
        let provider: Arc<dyn CameraStreamProvider> = provider.clone();
        async move {
            connect_and_run_with_shutdown_and_camera(
                &sock,
                svc,
                Some(provider),
                ReconnectConfig {
                    initial_backoff: Duration::from_millis(25),
                    max_backoff: Duration::from_millis(100),
                },
                shutdown_rx,
            )
            .await
        }
    });

    let _ = wait_for_print_service_online(&bins, &owo_home).await?;

    // 1. Open real `stream.open` (`transports: ["shm"]`, `fd_kind: "shm"`) through real `owod`.
    let mut raw_client = OwodRawClient::connect(owo_home.sock(), "conformance-viewer").await?;
    let payload_cap = OWOR_HEADER_BYTES + 64 * 32 * 4 + 1024;
    let (stream_id, shm_fd) = raw_client
        .open_shm_stream(PRINT_SERVICE_ID, "print_camera", payload_cap)
        .await?;
    assert!(stream_id >= 1);

    let viewer_shm = ShmCameraWriter::from_received_fd(shm_fd)?;

    // 2. Wait for real `owo-printd` to pump >= 2 committed `OWOR` RGBA8 frames (even seq >= 4).
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut observed_seq = 0u64;
    while Instant::now() < deadline {
        observed_seq = viewer_shm.seq();
        if observed_seq >= 4 && (observed_seq & 1) == 0 {
            break;
        }
        sleep(Duration::from_millis(15)).await;
    }
    assert!(
        observed_seq >= 4 && (observed_seq & 1) == 0,
        "expected >= 2 committed OWOR SHM frames via real owod stream.open, got seq={observed_seq}"
    );

    // 3. Verify decoded `OWOR` RGBA8 frame and raw SHM header layout byte-for-byte.
    let frame = viewer_shm
        .read_latest_frame()
        .ok_or("viewer failed to decode OWOR RGBA8 frame from owod-brokered SHM")?;
    assert_eq!(frame.width, 64);
    assert_eq!(frame.height, 32);
    assert_eq!(frame.rgba.len(), 64 * 32 * 4);
    assert_eq!(frame.rgba[0], 0xDE);
    assert_eq!(frame.rgba[1], 0xAD);
    assert_eq!(frame.rgba[3], 0xFF);
    assert!(frame.timestamp_ms >= 20_001);

    let (_raw_seq, raw_payload) = read_raw_owor_from_shm_file(
        viewer_shm.fd().as_raw_fd(),
        SHM_HEADER_BYTES + payload_cap,
    )?;
    assert_eq!(&raw_payload[0..4], OWOR_MAGIC);
    assert_eq!(
        u32::from_le_bytes(raw_payload[4..8].try_into()?),
        OWOR_VERSION
    );
    assert_eq!(u32::from_le_bytes(raw_payload[8..12].try_into()?), 64);
    assert_eq!(u32::from_le_bytes(raw_payload[12..16].try_into()?), 32);
    assert_eq!(
        u32::from_le_bytes(raw_payload[16..20].try_into()?),
        OWOR_FORMAT_RGBA8
    );
    assert!(decode_owor_rgba8_frame(&raw_payload).is_some());

    // 4. Send `stream.close` through real `owod` and verify the upstream camera stream drops cleanly.
    raw_client.close_stream(stream_id).await?;
    let stop_deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < stop_deadline {
        if provider.stream_dropped.load(Ordering::Acquire) {
            break;
        }
        sleep(Duration::from_millis(15)).await;
    }
    assert!(
        provider.stream_dropped.load(Ordering::Acquire),
        "camera stream must stop cleanly after real owod stream.close"
    );

    // 5. Malformed `stream.open` targeting an offline/unknown service returns SCREAMING_SNAKE_CASE error.
    let bad_stream = raw_client
        .request(
            "stream.open",
            json!({
                "service_id": "nonexistent_service",
                "purpose": "print_camera",
                "transports": ["shm"],
                "fd_kind": "shm",
            }),
        )
        .await?;
    assert_eq!(bad_stream["ok"], json!(false));
    let bad_code = bad_stream["error"]["code"]
        .as_str()
        .ok_or("missing error.code on malformed stream.open")?;
    assert_screaming_snake_case(bad_code);
    assert_eq!(bad_code, "UNAVAILABLE");

    drop(viewer_shm);
    drop(raw_client);
    let _ = shutdown_tx.send(true);
    timeout(Duration::from_secs(3), daemon_task).await???;
    let _ = owod.stop_gracefully().await?;
    Ok(())
}
