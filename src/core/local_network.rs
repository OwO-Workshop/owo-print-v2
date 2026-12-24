// SPDX-License-Identifier: Apache-2.0

//! macOS 15 Sequoia Local Network consent preflight (`Network.framework` `NWConnection`),
//! `EHOSTUNREACH`/`ENETUNREACH`/`EPERM` translation into actionable [`PrintError::LocalNetworkDenied`],
//! and best-effort `auth.perm_report` reporting over `owod.sock`.

use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use tokio::net::UnixStream;

use crate::core::error::PrintError;
use crate::core::lan_guard::LanSocketAddr;
use crate::daemon::{
    MAX_FRAME_BYTES, OWO_CTL_PROTOCOL, OWO_CTL_VERSION, connect_verified_async,
    default_peer_auth_policy_async, read_json_frame, reverify_post_hello_peer_async,
    write_json_frame,
};

/// Canonical macOS bundle identifier for `OwO Print.app`.
pub const PRINT_BUNDLE_ID: &str = "dev.owo.printd";

/// Canonical permission identifier in `owo-authd` (`auth.perm_report`).
pub const LOCAL_NETWORK_PERMISSION_ID: &str = "local_network";

/// Verified macOS System Settings deep link for Local Network privacy.
pub const LOCAL_NETWORK_SETTINGS_URL: &str =
    "x-apple.systempreferences:com.apple.preference.security?Privacy_LocalNetwork";

/// Human-readable macOS System Settings path for Local Network privacy.
pub const LOCAL_NETWORK_SETTINGS_PATH: &str =
    "System Settings -> Privacy & Security -> Local Network -> OwO Print";

/// Default bounded timeout for the Local Network consent preflight (`2s`).
pub const DEFAULT_PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(2);

/// Hard upper bound on Local Network consent preflight duration (`3s`).
pub const MAX_PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(3);

/// Apple `kDNSServiceErr_PolicyDenied` (`-65570`) reported by `NWConnection` when Sequoia
/// Local Network privacy blocks a LAN connection.
pub const DNS_SERVICE_ERR_POLICY_DENIED: i32 = -65_570;

const PERM_REPORT_SERVICE_CALL_TIMEOUT_MS: u64 = 2_000;

/// Normalized macOS TCC permission status matching `owo-authd`'s `TccStatus` wire enum.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalNetworkStatus {
    Granted,
    Denied,
    NotDetermined,
    Restricted,
    Unknown,
}

impl LocalNetworkStatus {
    /// Canonical lowercase wire string for `auth.perm_report`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::NotDetermined => "not_determined",
            Self::Restricted => "restricted",
            Self::Unknown => "unknown",
        }
    }
}

/// Result of a bounded Local Network consent preflight probe against a LAN printer address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalNetworkPreflightReport {
    pub status: LocalNetworkStatus,
    pub target: String,
    pub detail: String,
    pub elapsed_ms: u64,
}

/// Outcome of a best-effort `auth.perm_report` call over `owod.sock`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermReportDelivery {
    /// `owod` routed `auth.perm_report` to `owo-authd` and returned `ok: true`.
    Reported,
    /// `owod.sock` was offline, unreachable, or timed out (non-fatal).
    SkippedOffline(String),
    /// `owod` or `auth` rejected the call (e.g., `owo-authd` offline or pre-`#447`).
    UnsupportedOrRejected(String),
}

/// Platform-independent representation of a `Network.framework` `nw_connection_state_t` update
/// used for deterministic classification and unit testing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NwConnectionState {
    Invalid,
    Waiting,
    Preparing,
    Ready,
    Failed,
    Cancelled,
}

/// Platform-independent representation of `nw_error_domain_t`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NwErrorDomain {
    Invalid,
    Posix,
    Dns,
    Tls,
    Other(i32),
}

/// Returns `true` if a POSIX `errno` indicates a likely macOS 15+ Local Network privacy block.
#[must_use]
pub const fn is_local_network_denied_errno(raw_os_error: i32) -> bool {
    matches!(
        raw_os_error,
        libc::EHOSTUNREACH | libc::ENETUNREACH | libc::EPERM | libc::EACCES
    )
}

/// Returns `true` if an [`io::Error`] carries a POSIX errno indicative of a Sequoia Local Network
/// privacy block (`EHOSTUNREACH`, `ENETUNREACH`, `EPERM`, or `EACCES`).
#[must_use]
pub fn is_local_network_denied_io(err: &io::Error) -> bool {
    err.raw_os_error().is_some_and(is_local_network_denied_errno)
        || matches!(
            err.kind(),
            io::ErrorKind::HostUnreachable
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::PermissionDenied
        )
}

/// Builds an actionable user-facing message explaining how to grant Local Network access on macOS.
#[must_use]
pub fn format_local_network_denied_message(target: &str, cause: &str) -> String {
    format!(
        "LAN connection to {target} was blocked ({cause}). \
         Enable Local Network access for OwO Print ({PRINT_BUNDLE_ID}) in \
         {LOCAL_NETWORK_SETTINGS_PATH} ({LOCAL_NETWORK_SETTINGS_URL})."
    )
}

/// Returns an actionable Local Network denial message if `err` matches Sequoia Local Network
/// privacy blocking (`EHOSTUNREACH`, `ENETUNREACH`, `EPERM`, `EACCES`), or `None` otherwise.
#[must_use]
pub fn local_network_denied_message_for_io(err: &io::Error, target: &str) -> Option<String> {
    if !is_local_network_denied_io(err) {
        return None;
    }
    let cause = match err.raw_os_error() {
        Some(code) => format!("errno {code}: {err}"),
        None => err.to_string(),
    };
    Some(format_local_network_denied_message(target, &cause))
}

/// Translates a LAN socket [`io::Error`] into [`PrintError::LocalNetworkDenied`] when the error
/// matches Sequoia Local Network privacy denial (`EHOSTUNREACH`, `ENETUNREACH`, `EPERM`, `EACCES`),
/// leaving all other I/O errors as [`PrintError::Io`].
#[must_use]
pub fn translate_lan_io_error(err: io::Error, target: &str) -> PrintError {
    match local_network_denied_message_for_io(&err, target) {
        Some(msg) => PrintError::LocalNetworkDenied(msg),
        None => PrintError::Io(err),
    }
}

/// Translates a [`PrintError`] returned by a LAN operation, converting Local Network privacy I/O
/// failures into [`PrintError::LocalNetworkDenied`].
#[must_use]
pub fn translate_print_error(err: PrintError, target: &str) -> PrintError {
    match err {
        PrintError::Io(io_err) => translate_lan_io_error(io_err, target),
        other => other,
    }
}

/// Classifies a `Network.framework` `(state, error)` transition into a [`LocalNetworkStatus`]
/// decision (`Some(status)` = definitive observation, `None` = keep waiting until timeout).
#[must_use]
pub const fn classify_nw_transition(
    state: NwConnectionState,
    error: Option<(NwErrorDomain, i32)>,
) -> Option<LocalNetworkStatus> {
    match state {
        NwConnectionState::Ready => Some(LocalNetworkStatus::Granted),
        NwConnectionState::Failed => match error {
            // TCP RST (ECONNREFUSED) proves the packet crossed the LAN and Local Network is allowed.
            Some((NwErrorDomain::Posix, libc::ECONNREFUSED)) => Some(LocalNetworkStatus::Granted),
            Some((NwErrorDomain::Posix, code)) if is_local_network_denied_errno(code) => {
                Some(LocalNetworkStatus::Denied)
            }
            Some((NwErrorDomain::Dns, DNS_SERVICE_ERR_POLICY_DENIED)) => {
                Some(LocalNetworkStatus::Denied)
            }
            _ => Some(LocalNetworkStatus::Unknown),
        },
        NwConnectionState::Waiting => match error {
            // Network.framework delivers TCP RST (ECONNREFUSED) in Waiting state for retryable paths.
            Some((NwErrorDomain::Posix, libc::ECONNREFUSED)) => Some(LocalNetworkStatus::Granted),
            Some((NwErrorDomain::Posix, code)) if is_local_network_denied_errno(code) => {
                Some(LocalNetworkStatus::Denied)
            }
            Some((NwErrorDomain::Dns, DNS_SERVICE_ERR_POLICY_DENIED)) => {
                Some(LocalNetworkStatus::Denied)
            }
            _ => None,
        },
        NwConnectionState::Preparing | NwConnectionState::Invalid | NwConnectionState::Cancelled => {
            None
        }
    }
}

/// Clamps any caller-supplied preflight timeout to `(1ms..=MAX_PREFLIGHT_TIMEOUT)`.
#[must_use]
pub fn clamp_preflight_timeout(timeout: Duration) -> Duration {
    if timeout.is_zero() {
        Duration::from_millis(1)
    } else {
        timeout.min(MAX_PREFLIGHT_TIMEOUT)
    }
}

/// Builds the `arguments` object for `auth.perm_report`, strictly matching `owo-core#447`'s
/// `#[serde(deny_unknown_fields)]` `PermReportRequest` contract.
#[must_use]
pub fn build_auth_perm_report_params(status: LocalNetworkStatus) -> Value {
    json!({
        "host_id": "local",
        "bundle_id": PRINT_BUNDLE_ID,
        "permission": LOCAL_NETWORK_PERMISSION_ID,
        "status": status.as_str(),
    })
}

/// Builds the complete `owod` v2 `service.call` request frame for `auth.perm_report`.
#[must_use]
pub fn build_auth_perm_report_service_call(req_id: u64, status: LocalNetworkStatus) -> Value {
    build_auth_perm_report_service_call_with_timeout(
        req_id,
        status,
        PERM_REPORT_SERVICE_CALL_TIMEOUT_MS,
    )
}

fn build_auth_perm_report_service_call_with_timeout(
    req_id: u64,
    status: LocalNetworkStatus,
    timeout_ms: u64,
) -> Value {
    json!({
        "type": "req",
        "id": req_id,
        "method": "service.call",
        "params": {
            "service_id": "auth",
            "action": "perm_report",
            "arguments": build_auth_perm_report_params(status),
            "timeout_ms": timeout_ms.clamp(100, PERM_REPORT_SERVICE_CALL_TIMEOUT_MS),
        },
    })
}

/// Best-effort outbound `AF_UNIX` report of `dev.owo.printd`'s `local_network` permission status
/// to `owo-authd` via `owod.sock` (`service.call` -> `service_id: "auth"`, `action: "perm_report"`).
///
/// Always bounded by `timeout` (clamped `<= 3s`) and never returns an error that blocks startup or
/// `--doctor` if `owod` or `owo-authd` is offline or predates `owo-core#447`.
pub async fn report_local_network_permission_best_effort(
    socket_path: &Path,
    status: LocalNetworkStatus,
    timeout: Duration,
) -> PermReportDelivery {
    let bounded = clamp_preflight_timeout(timeout);
    let call_timeout_ms =
        u64::try_from(bounded.as_millis()).unwrap_or(PERM_REPORT_SERVICE_CALL_TIMEOUT_MS);
    match tokio::time::timeout(
        bounded,
        send_perm_report_once(socket_path, status, call_timeout_ms),
    )
    .await
    {
        Ok(delivery) => delivery,
        Err(_) => PermReportDelivery::SkippedOffline(format!(
            "timed out after {}ms talking to {}",
            bounded.as_millis(),
            socket_path.display()
        )),
    }
}

async fn send_perm_report_once(
    socket_path: &Path,
    status: LocalNetworkStatus,
    call_timeout_ms: u64,
) -> PermReportDelivery {
    let policy = match default_peer_auth_policy_async().await {
        Ok(p) => p,
        Err(err) => {
            return PermReportDelivery::SkippedOffline(format!(
                "peer-auth policy unavailable for {}: {err}",
                socket_path.display()
            ));
        }
    };
    let (mut stream, peer) = match connect_verified_async(socket_path, &policy).await {
        Ok(pair) => pair,
        Err(err) => {
            return PermReportDelivery::SkippedOffline(format!(
                "unable to connect to {}: {err}",
                socket_path.display()
            ));
        }
    };

    let pid = std::process::id();
    let hello = json!({
        "type": "req",
        "id": 1,
        "method": "hello",
        "params": {
            "protocol": OWO_CTL_PROTOCOL,
            "protocol_version": OWO_CTL_VERSION,
            "min_protocol_version": OWO_CTL_VERSION,
            "max_frame_bytes": MAX_FRAME_BYTES,
            "role": "client",
            "client": {
                "service_id": "print",
                "version": env!("CARGO_PKG_VERSION"),
                "pid": pid,
                "instance_id": format!("print-perm-{pid}"),
            },
            "capabilities": ["commands"],
        },
    });
    if let Err(err) = write_json_frame(&mut stream, &hello).await {
        return PermReportDelivery::SkippedOffline(format!("failed to send hello: {err}"));
    }

    match read_response_for_id(&mut stream, 1).await {
        Ok(resp) if resp.get("ok").and_then(Value::as_bool) == Some(true) => {}
        Ok(resp) => {
            return PermReportDelivery::UnsupportedOrRejected(format!(
                "owod rejected hello: {resp}"
            ));
        }
        Err(msg) => return PermReportDelivery::SkippedOffline(msg),
    }

    if let Err(err) = reverify_post_hello_peer_async(&stream, &peer, &policy).await {
        return PermReportDelivery::SkippedOffline(format!(
            "post-hello peer re-verification failed on {}: {err}",
            socket_path.display()
        ));
    }

    let call = build_auth_perm_report_service_call_with_timeout(3, status, call_timeout_ms);
    if let Err(err) = write_json_frame(&mut stream, &call).await {
        return PermReportDelivery::SkippedOffline(format!(
            "failed to send auth.perm_report: {err}"
        ));
    }

    match read_response_for_id(&mut stream, 3).await {
        Ok(resp) if resp.get("ok").and_then(Value::as_bool) == Some(true) => {
            PermReportDelivery::Reported
        }
        Ok(resp) => PermReportDelivery::UnsupportedOrRejected(format!(
            "auth.perm_report rejected or unavailable: {resp}"
        )),
        Err(msg) => PermReportDelivery::SkippedOffline(msg),
    }
}

async fn read_response_for_id(stream: &mut UnixStream, expected_id: u64) -> Result<Value, String> {
    for _ in 0..8 {
        let frame = read_json_frame(stream)
            .await
            .map_err(|err| format!("read error on owod.sock: {err}"))?
            .ok_or_else(|| "unexpected EOF on owod.sock".to_owned())?;
        match frame.get("type").and_then(Value::as_str) {
            Some("ping") => {
                let ts_ms = frame.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
                write_json_frame(stream, &json!({ "type": "pong", "ts_ms": ts_ms }))
                    .await
                    .map_err(|err| format!("failed to send pong on owod.sock: {err}"))?;
            }
            Some("notify") => {}
            Some("res") if frame.get("id").and_then(Value::as_u64) == Some(expected_id) => {
                return Ok(frame);
            }
            _ => {
                return Err(format!("unexpected frame waiting for id={expected_id}: {frame}"));
            }
        }
    }
    Err(format!(
        "exceeded frame limit waiting for response id={expected_id}"
    ))
}

/// Runs a bounded macOS `Network.framework` (`NWConnection`) Local Network consent preflight
/// against a validated LAN [`LanSocketAddr`] (non-macOS builds return a safe stub report).
///
/// The preflight is strictly bounded by `clamp_preflight_timeout(timeout)` (`<= 3s`) so it can
/// never stall daemon startup or `--doctor` indefinitely.
pub fn preflight_local_network_blocking(
    addr: LanSocketAddr,
    timeout: Duration,
) -> LocalNetworkPreflightReport {
    let bounded = clamp_preflight_timeout(timeout);
    let started = Instant::now();
    let target = addr.to_socket_addr().to_string();

    #[cfg(target_os = "macos")]
    {
        macos_nw::run_nw_connection_preflight(addr, bounded, started, target)
    }

    #[cfg(not(target_os = "macos"))]
    {
        let _ = (addr, bounded);
        LocalNetworkPreflightReport {
            status: LocalNetworkStatus::Unknown,
            target,
            detail: "macOS Local Network privacy preflight is only enforced on macOS".to_owned(),
            elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }
}

/// Async wrapper around [`preflight_local_network_blocking`] running on Tokio's blocking pool so
/// async tasks are never stalled while `NWConnection` waits up to `<= 3s`.
pub async fn preflight_local_network(
    addr: LanSocketAddr,
    timeout: Duration,
) -> LocalNetworkPreflightReport {
    let bounded = clamp_preflight_timeout(timeout);
    let target = addr.to_socket_addr().to_string();
    match tokio::task::spawn_blocking(move || preflight_local_network_blocking(addr, bounded)).await
    {
        Ok(report) => report,
        Err(err) => LocalNetworkPreflightReport {
            status: LocalNetworkStatus::Unknown,
            target,
            detail: format!("preflight task join error: {err}"),
            elapsed_ms: 0,
        },
    }
}

#[cfg(target_os = "macos")]
mod macos_nw {
    use std::ffi::{CString, c_char, c_int, c_ulong, c_void};
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    use super::{
        LocalNetworkPreflightReport, LocalNetworkStatus, NwConnectionState, NwErrorDomain,
        classify_nw_transition, format_local_network_denied_message,
    };
    use crate::core::lan_guard::LanSocketAddr;

    // Clang Block ABI flag indicating copy/dispose helpers are present in BlockDescriptor.
    const BLOCK_HAS_COPY_DISPOSE: c_int = 1 << 25;

    #[repr(C)]
    struct BlockDescriptor {
        reserved: c_ulong,
        size: c_ulong,
        copy_helper: unsafe extern "C" fn(*mut NwStateBlock, *const NwStateBlock),
        dispose_helper: unsafe extern "C" fn(*mut NwStateBlock),
    }

    #[repr(C)]
    struct NwStateBlock {
        isa: *const c_void,
        flags: c_int,
        reserved: c_int,
        invoke: unsafe extern "C" fn(*mut NwStateBlock, c_int, *mut c_void),
        descriptor: *const BlockDescriptor,
        ctx: *const NwPreflightShared,
    }

    struct NwPreflightState {
        // Definitive terminal observation (`Ready`, `Failed`, etc.).
        terminal: Option<(LocalNetworkStatus, String)>,
        // Most recent `Waiting` denial signal (retained until timeout in case the user clicks
        // Allow on the Sequoia consent dialog during the bounded window).
        waiting_denial: Option<String>,
    }

    struct NwPreflightShared {
        state: Mutex<NwPreflightState>,
        cv: Condvar,
    }

    #[link(name = "Network", kind = "framework")]
    unsafe extern "C" {
        static _nw_parameters_configure_protocol_default_configuration: *const c_void;
        static _nw_parameters_configure_protocol_disable: *const c_void;

        fn nw_parameters_create_secure_tcp(
            configure_tls: *const c_void,
            configure_tcp: *const c_void,
        ) -> *mut c_void;
        fn nw_endpoint_create_host(
            hostname: *const c_char,
            port: *const c_char,
        ) -> *mut c_void;
        fn nw_connection_create(
            endpoint: *mut c_void,
            parameters: *mut c_void,
        ) -> *mut c_void;
        fn nw_connection_set_queue(connection: *mut c_void, queue: *mut c_void);
        fn nw_connection_set_state_changed_handler(
            connection: *mut c_void,
            handler: *const c_void,
        );
        fn nw_connection_start(connection: *mut c_void);
        fn nw_connection_cancel(connection: *mut c_void);
        fn nw_error_get_error_domain(error: *mut c_void) -> c_int;
        fn nw_error_get_error_code(error: *mut c_void) -> c_int;
        fn nw_release(obj: *mut c_void);
    }

    unsafe extern "C" {
        static _NSConcreteStackBlock: [usize; 32];
        fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
        fn dispatch_release(object: *mut c_void);
    }

    static NW_STATE_BLOCK_DESCRIPTOR: BlockDescriptor = BlockDescriptor {
        reserved: 0,
        size: std::mem::size_of::<NwStateBlock>() as c_ulong,
        copy_helper: nw_block_copy,
        dispose_helper: nw_block_dispose,
    };

    unsafe extern "C" fn nw_block_copy(dst: *mut NwStateBlock, src: *const NwStateBlock) {
        // SAFETY: Clang Block runtime invokes `copy_helper` with valid `dst`/`src` when copying
        // our stack block to the heap. Incrementing `Arc`'s strong count keeps `NwPreflightShared`
        // alive until `nw_block_dispose` runs.
        unsafe {
            let ctx = (*src).ctx;
            if !ctx.is_null() {
                Arc::increment_strong_count(ctx);
            }
            (*dst).ctx = ctx;
        }
    }

    unsafe extern "C" fn nw_block_dispose(src: *mut NwStateBlock) {
        // SAFETY: Balances the `Arc::increment_strong_count` performed in `nw_block_copy`.
        unsafe {
            let ctx = (*src).ctx;
            if !ctx.is_null() {
                Arc::decrement_strong_count(ctx);
            }
        }
    }

    const fn decode_nw_state(raw: c_int) -> NwConnectionState {
        match raw {
            1 => NwConnectionState::Waiting,
            2 => NwConnectionState::Preparing,
            3 => NwConnectionState::Ready,
            4 => NwConnectionState::Failed,
            5 => NwConnectionState::Cancelled,
            _ => NwConnectionState::Invalid,
        }
    }

    const fn decode_nw_domain(raw: c_int) -> NwErrorDomain {
        match raw {
            0 => NwErrorDomain::Invalid,
            1 => NwErrorDomain::Posix,
            2 => NwErrorDomain::Dns,
            3 => NwErrorDomain::Tls,
            other => NwErrorDomain::Other(other),
        }
    }

    unsafe extern "C" fn nw_state_changed_invoke(
        block: *mut NwStateBlock,
        raw_state: c_int,
        error_ptr: *mut c_void,
    ) {
        // SAFETY: `block` is a valid heap-copied `NwStateBlock` holding a strong `Arc` reference
        // to `NwPreflightShared`, and `error_ptr` is either null or a valid `nw_error_t`.
        let shared = unsafe {
            let ctx = (*block).ctx;
            if ctx.is_null() {
                return;
            }
            &*ctx
        };

        let state = decode_nw_state(raw_state);
        let err_info = if error_ptr.is_null() {
            None
        } else {
            // SAFETY: `error_ptr` is non-null `nw_error_t` provided by Network.framework.
            let (domain, code) = unsafe {
                (
                    decode_nw_domain(nw_error_get_error_domain(error_ptr)),
                    nw_error_get_error_code(error_ptr),
                )
            };
            Some((domain, code))
        };

        let Ok(mut guard) = shared.state.lock() else {
            return;
        };

        match (state, classify_nw_transition(state, err_info)) {
            (NwConnectionState::Ready, Some(LocalNetworkStatus::Granted)) => {
                guard.terminal = Some((
                    LocalNetworkStatus::Granted,
                    "NWConnection reached ready state on LAN".to_owned(),
                ));
                shared.cv.notify_all();
            }
            (NwConnectionState::Waiting, Some(LocalNetworkStatus::Granted)) => {
                guard.terminal = Some((
                    LocalNetworkStatus::Granted,
                    "NWConnection reached LAN host (TCP ECONNREFUSED in waiting); Local Network permitted"
                        .to_owned(),
                ));
                shared.cv.notify_all();
            }
            (NwConnectionState::Failed, Some(status)) => {
                let detail = match err_info {
                    Some((NwErrorDomain::Posix, libc::ECONNREFUSED)) => {
                        "NWConnection reached LAN host (TCP ECONNREFUSED); Local Network permitted"
                            .to_owned()
                    }
                    Some((domain, code)) => {
                        format!("NWConnection failed ({domain:?}, code={code})")
                    }
                    None => "NWConnection failed without error code".to_owned(),
                };
                guard.terminal = Some((status, detail));
                shared.cv.notify_all();
            }
            (NwConnectionState::Waiting, Some(LocalNetworkStatus::Denied)) => {
                let detail = match err_info {
                    Some((domain, code)) => {
                        format!("NWConnection waiting ({domain:?}, code={code})")
                    }
                    None => "NWConnection waiting (Local Network policy blocked)".to_owned(),
                };
                guard.waiting_denial = Some(detail);
            }
            (NwConnectionState::Preparing, _) => {
                // User may have clicked Allow during the preflight window; clear any prior waiting denial.
                guard.waiting_denial = None;
            }
            _ => {}
        }
    }

    struct NwObjectGuard(*mut c_void);

    impl Drop for NwObjectGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned `nw_object_t` returned by `nw_*_create*`.
                unsafe { nw_release(self.0) };
            }
        }
    }

    struct NwConnectionGuard(*mut c_void);

    impl Drop for NwConnectionGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: Cancel before release so Network.framework stops probing and releases
                // the heap-copied state-changed handler block even on early exit.
                unsafe {
                    nw_connection_cancel(self.0);
                    nw_release(self.0);
                }
            }
        }
    }

    struct DispatchQueueGuard(*mut c_void);

    impl Drop for DispatchQueueGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned `dispatch_queue_t` from `dispatch_queue_create`.
                unsafe { dispatch_release(self.0) };
            }
        }
    }

    pub(super) fn run_nw_connection_preflight(
        addr: LanSocketAddr,
        timeout: Duration,
        started: Instant,
        target: String,
    ) -> LocalNetworkPreflightReport {
        let ip_str = addr.ip().to_string();
        let port_str = addr.port().to_string();
        let (Ok(c_host), Ok(c_port), Ok(c_label)) = (
            CString::new(ip_str),
            CString::new(port_str),
            CString::new("dev.owo.printd.local-network-preflight"),
        ) else {
            return LocalNetworkPreflightReport {
                status: LocalNetworkStatus::Unknown,
                target,
                detail: "failed to encode LAN address for Network.framework".to_owned(),
                elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            };
        };

        let shared = Arc::new(NwPreflightShared {
            state: Mutex::new(NwPreflightState {
                terminal: None,
                waiting_denial: None,
            }),
            cv: Condvar::new(),
        });

        // SAFETY: All pointers are null-checked before use and freed deterministically via RAII
        // guards (`NwObjectGuard` / `NwConnectionGuard` / `DispatchQueueGuard`). `NwStateBlock`
        // uses Clang Block ABI copy/dispose helpers to manage `Arc<NwPreflightShared>` lifetime
        // across `Block_copy`.
        let conn = unsafe {
            let queue = DispatchQueueGuard(dispatch_queue_create(c_label.as_ptr(), std::ptr::null()));
            if queue.0.is_null() {
                return LocalNetworkPreflightReport {
                    status: LocalNetworkStatus::Unknown,
                    target,
                    detail: "dispatch_queue_create returned null".to_owned(),
                    elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                };
            }

            let params = NwObjectGuard(nw_parameters_create_secure_tcp(
                _nw_parameters_configure_protocol_disable,
                _nw_parameters_configure_protocol_default_configuration,
            ));
            if params.0.is_null() {
                return LocalNetworkPreflightReport {
                    status: LocalNetworkStatus::Unknown,
                    target,
                    detail: "nw_parameters_create_secure_tcp returned null".to_owned(),
                    elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                };
            }

            let endpoint = NwObjectGuard(nw_endpoint_create_host(c_host.as_ptr(), c_port.as_ptr()));
            if endpoint.0.is_null() {
                return LocalNetworkPreflightReport {
                    status: LocalNetworkStatus::Unknown,
                    target,
                    detail: "nw_endpoint_create_host returned null".to_owned(),
                    elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                };
            }

            let conn = NwConnectionGuard(nw_connection_create(endpoint.0, params.0));
            if conn.0.is_null() {
                return LocalNetworkPreflightReport {
                    status: LocalNetworkStatus::Unknown,
                    target,
                    detail: "nw_connection_create returned null".to_owned(),
                    elapsed_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                };
            }

            nw_connection_set_queue(conn.0, queue.0);

            let block = NwStateBlock {
                isa: (&raw const _NSConcreteStackBlock).cast::<c_void>(),
                flags: BLOCK_HAS_COPY_DISPOSE,
                reserved: 0,
                invoke: nw_state_changed_invoke,
                descriptor: &raw const NW_STATE_BLOCK_DESCRIPTOR,
                ctx: Arc::as_ptr(&shared),
            };
            nw_connection_set_state_changed_handler(conn.0, (&raw const block).cast::<c_void>());
            nw_connection_start(conn.0);
            conn
        };

        let deadline = started + timeout;
        let (status, detail) = match shared.state.lock() {
            Ok(mut guard) => {
                loop {
                    if let Some((st, msg)) = guard.terminal.take() {
                        let detail = if st == LocalNetworkStatus::Denied {
                            format_local_network_denied_message(&target, &msg)
                        } else {
                            msg
                        };
                        break (st, detail);
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        if let Some(wait_err) = guard.waiting_denial.take() {
                            break (
                                LocalNetworkStatus::Denied,
                                format_local_network_denied_message(&target, &wait_err),
                            );
                        }
                        break (
                            LocalNetworkStatus::NotDetermined,
                            format!(
                                "NWConnection preflight to {target} did not resolve within {}ms \
                                 (printer offline or Local Network consent prompt pending)",
                                timeout.as_millis()
                            ),
                        );
                    }
                    let remaining = deadline.saturating_duration_since(now);
                    match shared.cv.wait_timeout(guard, remaining) {
                        Ok((next_guard, _)) => guard = next_guard,
                        Err(_) => {
                            break (
                                LocalNetworkStatus::Unknown,
                                "Local Network preflight synchronization lock poisoned".to_owned(),
                            );
                        }
                    }
                }
            }
            Err(_) => (
                LocalNetworkStatus::Unknown,
                "Local Network preflight synchronization lock poisoned".to_owned(),
            ),
        };

        drop(conn);

        let elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        LocalNetworkPreflightReport {
            status,
            target,
            detail,
            elapsed_ms,
        }
    }
}
