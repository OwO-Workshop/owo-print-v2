// SPDX-License-Identifier: Apache-2.0

//! Outbound-only `AF_UNIX` `owod` v2 control-plane daemon session (`u32 BE` length-prefixed JSON):
//! `hello` -> `service.register` -> `state.publish` -> `service.call` dispatch loop.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Map, Value, json};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

use crate::service::{
    PRINT_SERVICE_ID, PRINT_STATUS_STATE_KEY, PrintService, print_ability_manifest,
};

/// `owo-ctl` v2 protocol identifier.
pub const OWO_CTL_PROTOCOL: &str = "owo-ctl";

/// `owo-ctl` v2 wire protocol version.
pub const OWO_CTL_VERSION: &str = "2.0.0";

/// Maximum control-plane frame payload size (`256 KiB`).
pub const MAX_FRAME_BYTES: usize = 262_144;

/// Environment variable overriding the `owod` Unix socket path.
pub const ENV_OWO_CTL_SOCK: &str = "OWO_CTL_SOCK";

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

/// Writes a single `u32 BE` length-prefixed JSON frame.
pub async fn write_json_frame(stream: &mut UnixStream, value: &Value) -> Result<(), DaemonError> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.is_empty() || bytes.len() > MAX_FRAME_BYTES {
        return Err(DaemonError::Protocol(format!(
            "outbound frame size {} outside 1..={MAX_FRAME_BYTES}",
            bytes.len()
        )));
    }
    let len = u32::try_from(bytes.len())
        .map_err(|_| DaemonError::Protocol("frame length overflows u32".to_owned()))?;
    stream.write_all(&len.to_be_bytes()).await?;
    stream.write_all(&bytes).await?;
    stream.flush().await?;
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

async fn send_request_expect_ok(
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
    let resp = read_json_frame(stream)
        .await?
        .ok_or_else(|| DaemonError::Protocol(format!("EOF waiting for '{method}' response")))?;
    let ok = resp.get("ok").and_then(Value::as_bool).unwrap_or(false);
    if !ok {
        return Err(DaemonError::Protocol(format!(
            "'{method}' rejected by owod: {resp}"
        )));
    }
    Ok(resp)
}

/// Runs the full `owod` v2 session: `hello` -> `service.register` -> `state.publish` -> `service.call` dispatch loop.
pub async fn run_daemon_session(
    mut stream: UnixStream,
    service: Arc<PrintService>,
) -> Result<(), DaemonError> {
    let pid = std::process::id();
    let version = env!("CARGO_PKG_VERSION");

    // 1. Frame #1: hello
    send_request_expect_ok(
        &mut stream,
        1,
        "hello",
        json!({
            "protocol": OWO_CTL_PROTOCOL,
            "protocol_version": OWO_CTL_VERSION,
            "min_protocol_version": OWO_CTL_VERSION,
            "max_frame_bytes": MAX_FRAME_BYTES,
            "role": "service",
            "client": {
                "name": "owo-printd",
                "version": version,
                "pid": pid,
                "service_id": PRINT_SERVICE_ID,
            },
            "capabilities": ["service", "state"],
        }),
    )
    .await?;

    // 2. Frame #2: service.register with lean 13-tool AbilityManifest
    let abilities = print_ability_manifest();
    send_request_expect_ok(
        &mut stream,
        2,
        "service.register",
        json!({
            "service_id": PRINT_SERVICE_ID,
            "version": version,
            "pid": pid,
            "capabilities": ["service", "state"],
            "abilities": abilities,
        }),
    )
    .await?;

    // 3. Frame #3: state.publish initial print.status
    let mut next_req_id: u64 = 3;
    let initial_status = service.current_status_payload();
    send_request_expect_ok(
        &mut stream,
        next_req_id,
        "state.publish",
        json!({
            "service_id": PRINT_SERVICE_ID,
            "key": PRINT_STATUS_STATE_KEY,
            "payload": initial_status,
        }),
    )
    .await?;
    next_req_id += 1;

    // 4. service.call dispatch loop
    while let Some(frame) = read_json_frame(&mut stream).await? {
        let frame_type = frame.get("type").and_then(Value::as_str).unwrap_or("");
        match frame_type {
            "ping" => {
                let ts_ms = frame.get("ts_ms").and_then(Value::as_u64).unwrap_or(0);
                write_json_frame(&mut stream, &json!({ "type": "pong", "ts_ms": ts_ms })).await?;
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
                            write_json_frame(
                                &mut stream,
                                &json!({
                                    "type": "res",
                                    "id": id,
                                    "ok": false,
                                    "error": {
                                        "code": err.code(),
                                        "message": err.to_string(),
                                    },
                                }),
                            )
                            .await?;
                        }
                    }
                } else {
                    write_json_frame(
                        &mut stream,
                        &json!({
                            "type": "res",
                            "id": id,
                            "ok": false,
                            "error": {
                                "code": "method_not_found",
                                "message": format!("unsupported inbound method '{method}'"),
                            },
                        }),
                    )
                    .await?;
                }
            }
            _ => {
                // Ignore one-way notifications and responses.
                let _ = next_req_id;
            }
        }
    }

    Ok(())
}

/// Connects outbound-only to `socket_path` over `AF_UNIX` and runs the `owod` daemon session.
pub async fn connect_and_run(
    socket_path: &Path,
    service: Arc<PrintService>,
) -> Result<(), DaemonError> {
    let stream = UnixStream::connect(socket_path).await?;
    run_daemon_session(stream, service).await
}
