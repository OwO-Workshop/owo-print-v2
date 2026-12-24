// SPDX-License-Identifier: Apache-2.0

//! Focused offline daemon lifecycle, fault-injection, and manifest integration tests:
//! - Reconnect with exponential backoff after an `owod` socket drop (fresh `instance_id`)
//! - Graceful `SIGTERM` shutdown exit (`ExitCode::SUCCESS`) of the `owo-printd` binary
//! - Offline `run_daemon_session` reactive `state.publish`, `service.call` error framing, and
//!   unsupported top-level RPC method (`METHOD_NOT_FOUND`) coverage
//! - `owo-component.json` v2 schema conformance
//!
//! Full end-to-end `owod` v2 wire protocol, CLI, MCP, `StateTable`, `SCREAMING_SNAKE_CASE` error,
//! and `stream.open` SHM conformance live in `tests/owod_conformance.rs` against real `owod`/`owo`.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use owo_printd::core::backend::{CameraFrameStream, PrinterBackend, ProgressCallback};
use owo_printd::core::domain::{
    GcodeState, PrinterCommand, PrinterTelemetry, UploadTarget, UploadedProjectFile,
};
use owo_printd::core::error::PrintError;
use owo_printd::daemon::{
    ReconnectConfig, connect_and_run_with_shutdown, connect_and_run_with_shutdown_camera_and_policy,
    read_json_frame, run_daemon_session, write_json_frame,
};
use owo_printd::models::ModelLibrary;
use owo_printd::service::{PRINT_SERVICE_ID, PRINT_STATUS_STATE_KEY, PrintService, PrinterEntry};
use serde_json::{Value, json};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, watch};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> std::io::Result<Self> {
        let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!("/tmp/{prefix}-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(Self(dir))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard {
    child: Option<Child>,
    reaped: bool,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self {
            child: Some(child),
            reaped: false,
        }
    }

    fn id(&self) -> Option<u32> {
        self.child.as_ref().map(Child::id)
    }

    fn take(mut self) -> Option<Child> {
        self.reaped = true;
        self.child.take()
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if self.reaped {
            return;
        }
        if let Some(mut child) = self.child.take() {
            if matches!(child.try_wait(), Ok(Some(_))) {
                self.reaped = true;
                return;
            }
            if let Ok(pid) = i32::try_from(child.id())
                && pid > 0
            {
                // SAFETY: sending SIGTERM to our own live, unreaped test child process PID.
                unsafe {
                    let _ = libc::kill(pid, libc::SIGTERM);
                }
            }
            for _ in 0..20 {
                if matches!(child.try_wait(), Ok(Some(_))) {
                    self.reaped = true;
                    return;
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            let _ = child.kill();
            let _ = child.wait();
            self.reaped = true;
        }
    }
}

struct WatchOnlyBackend {
    telem_tx: watch::Sender<Option<PrinterTelemetry>>,
}

impl WatchOnlyBackend {
    fn new(initial: PrinterTelemetry) -> Self {
        let (telem_tx, _) = watch::channel(Some(initial));
        Self { telem_tx }
    }

    fn push_telemetry(&self, telemetry: PrinterTelemetry) {
        let _ = self.telem_tx.send(Some(telemetry));
    }
}

#[async_trait]
impl PrinterBackend for WatchOnlyBackend {
    async fn connect(&self) -> Result<(), PrintError> {
        Ok(())
    }

    async fn disconnect(&self) -> Result<(), PrintError> {
        Ok(())
    }

    fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
        self.telem_tx.subscribe()
    }

    async fn send_command(&self, _cmd: PrinterCommand) -> Result<(), PrintError> {
        Ok(())
    }

    async fn upload_3mf(
        &self,
        _file: File,
        target: UploadTarget,
        _plate_index: u32,
        _on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError> {
        Ok(UploadedProjectFile {
            remote_path: format!("/{}", target.remote_filename),
            project_url: format!("file:///mnt/sdcard/{}", target.remote_filename),
            bytes_written: 0,
            sha256_hex: "0".repeat(64),
        })
    }

    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
        let (_tx, rx) = mpsc::channel(1);
        Ok(rx)
    }
}

/// Minimal 3-frame `owod` socket handshake acceptor for offline disconnect/SIGTERM fault tests.
async fn accept_minimal_handshake(
    server: &mut UnixStream,
) -> Result<Value, Box<dyn std::error::Error>> {
    let hello = read_json_frame(server)
        .await?
        .ok_or("missing hello frame")?;
    assert_eq!(hello.get("method"), Some(&json!("hello")));
    assert_eq!(hello["params"]["role"], json!("product"));
    assert_eq!(hello["params"]["client"]["service_id"], json!(PRINT_SERVICE_ID));
    write_json_frame(
        server,
        &json!({ "type": "res", "id": hello["id"], "ok": true, "result": {} }),
    )
    .await?;

    let reg = read_json_frame(server)
        .await?
        .ok_or("missing service.register frame")?;
    assert_eq!(reg.get("method"), Some(&json!("service.register")));
    write_json_frame(
        server,
        &json!({ "type": "res", "id": reg["id"], "ok": true, "result": {} }),
    )
    .await?;

    let state_pub = read_json_frame(server)
        .await?
        .ok_or("missing initial state.publish frame")?;
    assert_eq!(state_pub.get("method"), Some(&json!("state.publish")));
    assert_eq!(state_pub["params"]["key"], json!(PRINT_STATUS_STATE_KEY));
    Ok(hello)
}

#[tokio::test]
async fn daemon_reconnects_after_owod_socket_drop() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let base = TempDirGuard::new("opd-reconn")?;
    fs::set_permissions(base.path(), fs::Permissions::from_mode(0o700))?;
    let sock_path = base.path().join("owod.sock");

    let models = ModelLibrary::open(base.path().join("models"))?;
    let svc = Arc::new(PrintService::new(models));
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let sock_clone = sock_path.clone();
    let svc_clone = Arc::clone(&svc);
    let cfg = ReconnectConfig {
        initial_backoff: Duration::from_millis(50),
        max_backoff: Duration::from_millis(200),
    };
    let daemon_task = tokio::spawn(async move {
        connect_and_run_with_shutdown(&sock_clone, svc_clone, cfg, shutdown_rx).await
    });

    // Session 1: accept, handshake, then drop the socket to simulate an abrupt owod restart.
    let (mut conn1, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    let hello1 = accept_minimal_handshake(&mut conn1).await?;
    drop(conn1);

    // Session 2: daemon must automatically reconnect with a fresh instance_id.
    let (mut conn2, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await??;
    let hello2 = accept_minimal_handshake(&mut conn2).await?;
    assert_ne!(
        hello1["params"]["client"]["instance_id"],
        hello2["params"]["client"]["instance_id"]
    );

    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), daemon_task).await???;
    drop(conn2);
    drop(listener);
    Ok(())
}

#[tokio::test]
async fn daemon_binary_exits_gracefully_on_sigterm() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let base = TempDirGuard::new("opd-sigterm")?;
    fs::set_permissions(base.path(), fs::Permissions::from_mode(0o700))?;
    let sock_path = base.path().join("owod.sock");
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

    let bin_path = env!("CARGO_BIN_EXE_owo-printd");
    let child = ChildGuard::new(
        Command::new(bin_path)
            .arg("--socket")
            .arg(&sock_path)
            .env("OWO_HOME", base.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?,
    );

    let (mut conn, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    let _ = accept_minimal_handshake(&mut conn).await?;

    let child_pid = i32::try_from(child.id().ok_or("missing child pid")?)?;
    assert!(child_pid > 0, "expected positive child pid");
    // SAFETY: sending SIGTERM to our own live spawned child process PID.
    let rc = unsafe { libc::kill(child_pid, libc::SIGTERM) };
    assert_eq!(rc, 0, "libc::kill(SIGTERM) failed");

    let mut raw_child = child.take().ok_or("child already taken")?;
    let status = tokio::task::spawn_blocking(move || {
        for _ in 0..60 {
            if let Some(st) = raw_child.try_wait()? {
                return Ok::<_, std::io::Error>(st);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = raw_child.kill();
        raw_child.wait()
    })
    .await??;

    assert!(
        status.success(),
        "owo-printd should exit cleanly (code 0) on SIGTERM, got: {status}"
    );

    drop(conn);
    drop(listener);
    Ok(())
}

#[tokio::test]
async fn offline_session_publishes_reactive_state_and_frames_errors()
-> Result<(), Box<dyn std::error::Error>> {
    let base = TempDirGuard::new("opd-sess")?;
    let models = ModelLibrary::open(base.path().join("models"))?;
    let backend = Arc::new(WatchOnlyBackend::new(PrinterTelemetry {
        gcode_state: GcodeState::Idle,
        ..PrinterTelemetry::default()
    }));
    let mut svc = PrintService::new(models);
    svc.register_printer(PrinterEntry {
        id: "h2c-offline".to_owned(),
        name: "Bambu H2C".to_owned(),
        model: "h2c".to_owned(),
        backend: Arc::clone(&backend) as Arc<dyn PrinterBackend>,
    });
    let svc = Arc::new(svc);

    let (mut server, client) = UnixStream::pair()?;
    let session = tokio::spawn(run_daemon_session(client, Arc::clone(&svc)));

    let _ = accept_minimal_handshake(&mut server).await?;

    // 1. Reactive state.publish on backend telemetry change.
    backend.push_telemetry(PrinterTelemetry {
        gcode_state: GcodeState::Running,
        print_percent: Some(55),
        ..PrinterTelemetry::default()
    });
    let reactive = tokio::time::timeout(Duration::from_secs(2), read_json_frame(&mut server))
        .await??
        .ok_or("missing reactive state.publish frame")?;
    assert_eq!(reactive["method"], json!("state.publish"));
    assert_eq!(reactive["params"]["payload"]["state"], json!("printing"));
    assert_eq!(reactive["params"]["payload"]["progress_pct"], json!(55));

    // 2. Service error framing (`SCREAMING_SNAKE_CASE` INVALID_PARAMS).
    write_json_frame(
        &mut server,
        &json!({
            "type": "req",
            "id": 2,
            "method": "service.call",
            "params": { "action": "set_speed", "arguments": { "speed": "warp9" } },
        }),
    )
    .await?;
    let err_res = tokio::time::timeout(Duration::from_secs(2), read_json_frame(&mut server))
        .await??
        .ok_or("missing service.call error response")?;
    assert_eq!(err_res["id"], json!(2));
    assert_eq!(err_res["ok"], json!(false));
    assert_eq!(err_res["error"]["code"], json!("INVALID_PARAMS"));

    // 3. Unsupported inbound top-level RPC method -> METHOD_NOT_FOUND (unreachable via real owod).
    write_json_frame(
        &mut server,
        &json!({
            "type": "req",
            "id": 4,
            "method": "bogus.top_level_rpc",
            "params": {},
        }),
    )
    .await?;
    let method_err = tokio::time::timeout(Duration::from_secs(2), read_json_frame(&mut server))
        .await??
        .ok_or("missing top-level METHOD_NOT_FOUND response")?;
    assert_eq!(method_err["id"], json!(4));
    assert_eq!(method_err["ok"], json!(false));
    assert_eq!(method_err["error"]["code"], json!("METHOD_NOT_FOUND"));

    drop(server);
    tokio::time::timeout(Duration::from_secs(2), session).await???;
    Ok(())
}

#[test]
fn owo_component_manifest_conforms_to_v2_schema() -> Result<(), Box<dyn std::error::Error>> {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("owo-component.json");
    let raw = fs::read_to_string(&manifest_path)?;
    let manifest: Value = serde_json::from_str(&raw)?;

    assert_eq!(manifest["schema_version"], json!(2));
    assert_eq!(manifest["service_id"], json!("print"));
    assert_eq!(manifest["transport"], json!("owod"));
    assert_eq!(manifest["bundle_name"], json!("OwO Print.app"));
    assert_eq!(manifest["executable_rel"], json!("Contents/MacOS/owo-printd"));
    assert_eq!(manifest["launch"]["bundle_name"], json!("OwO Print.app"));
    assert_eq!(
        manifest["launch"]["executable_rel"],
        json!("Contents/MacOS/owo-printd")
    );
    assert_eq!(
        manifest["launch"]["keep_alive"],
        json!({ "SuccessfulExit": false })
    );
    assert_eq!(
        manifest["launch"]["associated_bundle_identifiers"],
        json!(["dev.owo.printd"]),
        "must bind LaunchAgent to OwO Print.app (dev.owo.printd), never Zone B1 dev.owo.mux"
    );

    let checks = manifest["doctor"]["checks"]
        .as_array()
        .ok_or("doctor.checks must be an array")?;
    let mode_check = checks
        .iter()
        .find(|c| c["kind"] == json!("mode_check"))
        .ok_or("missing mode_check doctor probe")?;
    assert_eq!(
        mode_check["target_rel"],
        json!("models"),
        "mode_check target_rel must be 'models' to avoid double-joining products/print"
    );

    let cmd_check = checks
        .iter()
        .find(|c| c["kind"] == json!("command"))
        .ok_or("missing kind='command' doctor probe for --doctor")?;
    assert!(cmd_check["id"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(
        manifest["doctor"]["bin_rel"],
        json!("Contents/MacOS/owo-printd")
    );
    assert_eq!(manifest["doctor"]["args"], json!(["--doctor"]));

    Ok(())
}

#[tokio::test]
async fn adversarial_connect_rejects_symlink_and_bad_modes_with_security_halt()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let base = TempDirGuard::new("opd-adv-mode")?;
    fs::set_permissions(base.path(), fs::Permissions::from_mode(0o700))?;
    let models = ModelLibrary::open(base.path().join("models"))?;
    let svc = Arc::new(PrintService::new(models));
    let cfg = ReconnectConfig {
        initial_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(60),
    };

    // 1. World/group-accessible parent directory (0755) must halt immediately, not connect or retry.
    let bad_dir = base.path().join("bad-dir");
    fs::create_dir_all(&bad_dir)?;
    fs::set_permissions(&bad_dir, fs::Permissions::from_mode(0o755))?;
    let bad_dir_sock = bad_dir.join("owod.sock");
    let _bad_dir_listener = UnixListener::bind(&bad_dir_sock)?;
    fs::set_permissions(&bad_dir_sock, fs::Permissions::from_mode(0o600))?;
    let (_tx1, rx1) = watch::channel(false);
    let res_dir = tokio::time::timeout(
        Duration::from_secs(2),
        connect_and_run_with_shutdown(&bad_dir_sock, Arc::clone(&svc), cfg, rx1),
    )
    .await?;
    assert!(
        res_dir.as_ref().is_err_and(|e| e.is_security_halted()),
        "0755 socket parent dir must fail closed with SecurityHalted, got: {res_dir:?}"
    );

    // 2. Group/world-readable socket file (0644) in a 0700 dir must halt immediately.
    let good_dir = base.path().join("good-dir");
    fs::create_dir_all(&good_dir)?;
    fs::set_permissions(&good_dir, fs::Permissions::from_mode(0o700))?;
    let bad_sock = good_dir.join("owod.sock");
    let _bad_sock_listener = UnixListener::bind(&bad_sock)?;
    fs::set_permissions(&bad_sock, fs::Permissions::from_mode(0o644))?;
    let (_tx2, rx2) = watch::channel(false);
    let res_sock = tokio::time::timeout(
        Duration::from_secs(2),
        connect_and_run_with_shutdown(&bad_sock, Arc::clone(&svc), cfg, rx2),
    )
    .await?;
    assert!(
        res_sock.as_ref().is_err_and(|e| e.is_security_halted()),
        "0644 socket file must fail closed with SecurityHalted, got: {res_sock:?}"
    );

    // 3. Symlink socket path pointing to a 0600 socket must halt immediately.
    let real_sock = good_dir.join("real.sock");
    let _real_listener = UnixListener::bind(&real_sock)?;
    fs::set_permissions(&real_sock, fs::Permissions::from_mode(0o600))?;
    let sym_sock = good_dir.join("link.sock");
    symlink(&real_sock, &sym_sock)?;
    let (_tx3, rx3) = watch::channel(false);
    let res_sym = tokio::time::timeout(
        Duration::from_secs(2),
        connect_and_run_with_shutdown(&sym_sock, Arc::clone(&svc), cfg, rx3),
    )
    .await?;
    assert!(
        res_sym.as_ref().is_err_and(|e| e.is_security_halted()),
        "symlink socket must fail closed with SecurityHalted, got: {res_sym:?}"
    );

    // 4. Symlink parent directory must halt immediately.
    let sym_dir = base.path().join("sym-dir");
    symlink(&good_dir, &sym_dir)?;
    let sym_dir_sock = sym_dir.join("real.sock");
    let (_tx4, rx4) = watch::channel(false);
    let res_sym_dir = tokio::time::timeout(
        Duration::from_secs(2),
        connect_and_run_with_shutdown(&sym_dir_sock, Arc::clone(&svc), cfg, rx4),
    )
    .await?;
    assert!(
        res_sym_dir.as_ref().is_err_and(|e| e.is_security_halted()),
        "symlink parent dir must fail closed with SecurityHalted, got: {res_sym_dir:?}"
    );

    // 5. Untrusted peer (Team-ID mismatch under PeerAuthPolicy) must halt immediately.
    let untrusted_policy = owo_ctl::PeerAuthPolicy {
        verify_code_signing: true,
        required_team_id: Some("UNTRUSTED0".to_owned()),
        ..owo_ctl::PeerAuthPolicy::default()
    };
    let (_tx5, rx5) = watch::channel(false);
    let res_untrusted = tokio::time::timeout(
        Duration::from_secs(2),
        connect_and_run_with_shutdown_camera_and_policy(
            &real_sock,
            Arc::clone(&svc),
            None,
            cfg,
            untrusted_policy,
            rx5,
        ),
    )
    .await?;
    assert!(
        res_untrusted.as_ref().is_err_and(|e| e.is_security_halted()),
        "untrusted peer must fail closed with SecurityHalted, got: {res_untrusted:?}"
    );

    Ok(())
}

#[tokio::test]
async fn adversarial_framing_rejects_deep_json_and_reserved_header_bits()
-> Result<(), Box<dyn std::error::Error>> {
    use tokio::io::AsyncWriteExt;

    // 1. JSON nesting depth > 64 (depth 65) must be rejected fail-closed by read_json_frame.
    let (mut writer, mut reader) = UnixStream::pair()?;
    let mut deep = String::new();
    for _ in 0..65 {
        deep.push('[');
    }
    for _ in 0..65 {
        deep.push(']');
    }
    let deep_bytes = deep.as_bytes();
    let len = u32::try_from(deep_bytes.len())?;
    writer.write_all(&len.to_be_bytes()).await?;
    writer.write_all(deep_bytes).await?;
    writer.flush().await?;

    let deep_res = tokio::time::timeout(Duration::from_secs(2), read_json_frame(&mut reader)).await?;
    assert!(
        deep_res.is_err(),
        "JSON depth 65 (> MAX_JSON_DEPTH=64) must be rejected, got: {deep_res:?}"
    );

    // 2. Reserved/non-JSON 0xC000_0000 header bits (bit 30 CBOR, bit 31 inband, both) must fail closed.
    for word in [0x4000_0002u32, 0x8000_0002u32, 0xC000_0002u32] {
        let (mut w, mut r) = UnixStream::pair()?;
        w.write_all(&word.to_be_bytes()).await?;
        w.write_all(b"{}").await?;
        w.flush().await?;
        let res = tokio::time::timeout(Duration::from_secs(2), read_json_frame(&mut r)).await?;
        assert!(
            res.is_err(),
            "frame header {word:#010x} must be rejected, got: {res:?}"
        );
    }

    // 3. Live run_daemon_session must also fail closed on overly deep inbound JSON frames.
    let base = TempDirGuard::new("opd-adv-sess")?;
    let models = ModelLibrary::open(base.path().join("models"))?;
    let svc = Arc::new(PrintService::new(models));
    let (mut server, client) = UnixStream::pair()?;
    let session = tokio::spawn(run_daemon_session(client, Arc::clone(&svc)));
    let _ = accept_minimal_handshake(&mut server).await?;

    server.write_all(&len.to_be_bytes()).await?;
    server.write_all(deep_bytes).await?;
    server.flush().await?;
    let sess_res = tokio::time::timeout(Duration::from_secs(2), session).await??;
    assert!(
        sess_res.is_err(),
        "live daemon session must reject JSON depth > 64, got: {sess_res:?}"
    );

    // 4. Live run_daemon_session must also fail closed on 0xC000_0000 reserved header words.
    let (mut server2, client2) = UnixStream::pair()?;
    let session2 = tokio::spawn(run_daemon_session(client2, svc));
    let _ = accept_minimal_handshake(&mut server2).await?;

    server2.write_all(&0xC000_0002u32.to_be_bytes()).await?;
    server2.write_all(b"{}").await?;
    server2.flush().await?;
    let sess_res2 = tokio::time::timeout(Duration::from_secs(2), session2).await??;
    assert!(
        sess_res2.is_err(),
        "live daemon session must reject 0xC000_0000 header, got: {sess_res2:?}"
    );

    Ok(())
}

#[tokio::test]
async fn adversarial_handshake_errors_halt_on_security_and_exit_cleanly_on_conflict()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let base = TempDirGuard::new("opd-adv-hs")?;
    fs::set_permissions(base.path(), fs::Permissions::from_mode(0o700))?;
    let models = ModelLibrary::open(base.path().join("models"))?;
    let svc = Arc::new(PrintService::new(models));
    let cfg = ReconnectConfig {
        initial_backoff: Duration::from_secs(30),
        max_backoff: Duration::from_secs(60),
    };

    // 1. Invalid path (`..` traversal) fails immediately before entering reconnect loop.
    let (_tx_inv, rx_inv) = watch::channel(false);
    let inv_res = tokio::time::timeout(
        Duration::from_secs(2),
        connect_and_run_with_shutdown(
            Path::new("/tmp/../etc/owod.sock"),
            Arc::clone(&svc),
            cfg,
            rx_inv,
        ),
    )
    .await?;
    assert!(inv_res.is_err(), "traversal path must fail immediately");

    // 2. Handshake rejection with UNAUTHORIZED or PTY_ANCESTRY_DENIED halts with SecurityHalted.
    for code in ["UNAUTHORIZED", "PTY_ANCESTRY_DENIED"] {
        let sock_path = base.path().join(format!("{code}.sock"));
        let listener = UnixListener::bind(&sock_path)?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;
        let server = tokio::spawn(async move {
            if let Ok((mut conn, _)) = listener.accept().await
                && let Ok(Some(hello)) = read_json_frame(&mut conn).await
            {
                let _ = write_json_frame(
                    &mut conn,
                    &json!({
                        "type": "res",
                        "id": hello["id"],
                        "ok": false,
                        "error": { "code": code, "message": "denied by policy" }
                    }),
                )
                .await;
            }
        });
        let (_tx, rx) = watch::channel(false);
        let res = tokio::time::timeout(
            Duration::from_secs(2),
            connect_and_run_with_shutdown(&sock_path, Arc::clone(&svc), cfg, rx),
        )
        .await?;
        assert!(
            res.as_ref().is_err_and(|e| e.is_security_halted()),
            "handshake {code} must trigger SecurityHalted without retry, got: {res:?}"
        );
        let _ = server.await;
    }

    // 3. service.register rejection with CONFLICT exits cleanly (Ok(()), zero retry).
    let conflict_sock = base.path().join("conflict.sock");
    let listener = UnixListener::bind(&conflict_sock)?;
    fs::set_permissions(&conflict_sock, fs::Permissions::from_mode(0o600))?;
    let server = tokio::spawn(async move {
        if let Ok((mut conn, _)) = listener.accept().await
            && let Ok(Some(hello)) = read_json_frame(&mut conn).await
        {
            let _ = write_json_frame(
                &mut conn,
                &json!({ "type": "res", "id": hello["id"], "ok": true, "result": {} }),
            )
            .await;
            if let Ok(Some(reg)) = read_json_frame(&mut conn).await {
                let _ = write_json_frame(
                    &mut conn,
                    &json!({
                        "type": "res",
                        "id": reg["id"],
                        "ok": false,
                        "error": { "code": "CONFLICT", "message": "already registered" }
                    }),
                )
                .await;
            }
        }
    });
    let (_tx_c, rx_c) = watch::channel(false);
    let conflict_res = tokio::time::timeout(
        Duration::from_secs(2),
        connect_and_run_with_shutdown(&conflict_sock, svc, cfg, rx_c),
    )
    .await?;
    assert!(
        conflict_res.is_ok(),
        "duplicate service CONFLICT must exit cleanly without retry, got: {conflict_res:?}"
    );
    let _ = server.await;

    Ok(())
}
