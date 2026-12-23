// SPDX-License-Identifier: Apache-2.0

//! Focused offline daemon lifecycle and manifest integration tests:
//! - Reconnect with exponential backoff after an `owod` socket drop (fresh `instance_id`)
//! - Graceful `SIGTERM` shutdown exit (`ExitCode::SUCCESS`) of the `owo-printd` binary
//! - `owo-component.json` v2 schema conformance
//!
//! Full end-to-end `owod` v2 wire protocol, CLI, MCP, `StateTable`, `SCREAMING_SNAKE_CASE` error,
//! and `stream.open` SHM conformance live in `tests/owod_conformance.rs` against real `owod`/`owo`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use owo_printd::daemon::{
    ReconnectConfig, connect_and_run_with_shutdown, read_json_frame, write_json_frame,
};
use owo_printd::models::ModelLibrary;
use owo_printd::service::{PRINT_SERVICE_ID, PRINT_STATUS_STATE_KEY, PrintService};
use serde_json::{Value, json};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    PathBuf::from(format!("/tmp/{prefix}-{}-{n}", std::process::id()))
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
    let base = unique_temp_dir("opd-reconn");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;
    let sock_path = base.join("owod.sock");

    let models = ModelLibrary::open(base.join("models"))?;
    let svc = Arc::new(PrintService::new(models));
    let listener = UnixListener::bind(&sock_path)?;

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
    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[tokio::test]
async fn daemon_binary_exits_gracefully_on_sigterm() -> Result<(), Box<dyn std::error::Error>> {
    let base = unique_temp_dir("opd-sigterm");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;
    let sock_path = base.join("owod.sock");
    let listener = UnixListener::bind(&sock_path)?;

    let bin_path = env!("CARGO_BIN_EXE_owo-printd");
    let mut child = Command::new(bin_path)
        .arg("--socket")
        .arg(&sock_path)
        .env("OWO_HOME", &base)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;

    let (mut conn, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    let _ = accept_minimal_handshake(&mut conn).await?;

    let child_pid = i32::try_from(child.id())?;
    // SAFETY: sending SIGTERM to our own spawned child process PID.
    let rc = unsafe { libc::kill(child_pid, libc::SIGTERM) };
    assert_eq!(rc, 0, "libc::kill(SIGTERM) failed");

    let status = tokio::task::spawn_blocking(move || {
        for _ in 0..60 {
            if let Some(st) = child.try_wait()? {
                return Ok::<_, std::io::Error>(st);
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = child.kill();
        child.wait()
    })
    .await??;

    assert!(
        status.success(),
        "owo-printd should exit cleanly (code 0) on SIGTERM, got: {status}"
    );

    drop(conn);
    drop(listener);
    let _ = fs::remove_dir_all(&base);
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
    assert_eq!(
        manifest["launch"]["keep_alive"],
        json!({ "SuccessfulExit": false })
    );
    assert!(
        manifest["launch"]
            .get("associated_bundle_identifiers")
            .is_none(),
        "must not attach dev.owo.mux associated_bundle_identifiers to printd"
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
    assert_eq!(manifest["doctor"]["bin_rel"], json!("libexec/owo-printd"));
    assert_eq!(manifest["doctor"]["args"], json!(["--doctor"]));

    Ok(())
}
