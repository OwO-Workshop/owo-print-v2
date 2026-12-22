// SPDX-License-Identifier: Apache-2.0

//! Tier 2/3 integration tests exercising the full `owod` v2 `AF_UNIX` wire protocol:
//! - `hello` (`role: "product"`, `client.instance_id`, `features: ["scm_rights"]`, capabilities)
//! - `service.register` (`SurfaceSpec { surface: "print", path: "view" }`, `risk_tier`, 13 tools)
//! - `SCREAMING_SNAKE_CASE` `owo-ctl` `ErrorCode` responses (no `NOT_FOUND`)
//! - Live reactive `state.publish` updates on printer telemetry changes
//! - Reconnect with exponential backoff after `owod` socket drop
//! - Graceful `SIGTERM` shutdown exit (`ExitCode::SUCCESS`)
//! - `owo-component.json` v2 schema conformance

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use owo_printd::core::backend::{CameraFrameStream, PrinterBackend, ProgressCallback};
use owo_printd::core::domain::{
    AmsUnit, FilamentTray, GcodeState, NozzleState, PrinterCommand, PrinterTelemetry, UploadTarget,
    UploadedProjectFile,
};
use owo_printd::core::error::PrintError;
use owo_printd::daemon::{
    ReconnectConfig, connect_and_run_with_shutdown, read_json_frame, run_daemon_session,
    write_json_frame,
};
use owo_printd::models::ModelLibrary;
use owo_printd::service::{
    PRINT_SERVICE_ID, PRINT_STATUS_STATE_KEY, PRINT_TOOL_NAMES, PrintService, PrinterEntry,
};
use owo_printd::slicer::{
    ModelInfo, SliceOutput, SliceRequest, SlicedArchiveManifest, SlicerBackend, SlicerError,
    SlicerKind, SlicerProbe,
};
use serde_json::{Value, json};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::watch;

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_temp_dir(prefix: &str) -> PathBuf {
    let n = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()))
}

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
        self.commands
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn recorded_uploads(&self) -> Vec<String> {
        self.uploads
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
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
        let (_tx, rx) = tokio::sync::mpsc::channel(1);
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
            .map_err(|e| SlicerError::Io(std::io::Error::other(e.to_string())))?;
        std::io::Write::write_all(
            &mut writer,
            b"; mock sliced benchy\nM1002 gcode_claim_action : 2\nM104 S220\nM140 S60\nG1 X10 Y10\n",
        )?;
        writer
            .finish()
            .map_err(|e| SlicerError::Io(std::io::Error::other(e.to_string())))?;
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
            duration_ms: 12,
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
                    color_rgba: Some("00AE42FF".to_owned()), // Green
                    remain_percent: Some(90),
                    nozzle_temp_min_c: Some(190),
                    nozzle_temp_max_c: Some(230),
                    bed_temp_c: Some(60),
                    tag_uid: None,
                },
                FilamentTray {
                    id: 1,
                    material: Some("PLA".to_owned()),
                    color_rgba: Some("C12E1FFF".to_owned()), // Red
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

/// Completes the mandatory 3-frame `owod` v2 startup handshake and asserts exact wire conformance.
async fn perform_and_verify_handshake(
    server: &mut UnixStream,
) -> Result<(Value, Value, Value), Box<dyn std::error::Error>> {
    // 1. Expect hello (odd client req.id == 1)
    let hello = read_json_frame(server)
        .await?
        .ok_or("missing hello frame")?;
    assert_eq!(hello.get("type"), Some(&json!("req")));
    let hello_id = hello["id"].as_u64().ok_or("hello missing numeric id")?;
    assert!(hello_id >= 1 && hello_id % 2 == 1, "client req.id must be odd: {hello_id}");
    assert_eq!(hello.get("method"), Some(&json!("hello")));
    let hparams = &hello["params"];
    assert_eq!(hparams["protocol"], json!("owo-ctl"));
    assert_eq!(hparams["protocol_version"], json!("2.0.0"));
    assert_eq!(hparams["min_protocol_version"], json!("2.0.0"));
    assert_eq!(hparams["role"], json!("product"));
    assert_eq!(hparams["client"]["service_id"], json!(PRINT_SERVICE_ID));
    assert!(
        hparams["client"].get("name").is_none(),
        "hello.client must not carry legacy 'name' field: {hparams}"
    );
    let instance_id = hparams["client"]["instance_id"]
        .as_str()
        .ok_or("hello.client.instance_id must be a string")?;
    assert!(!instance_id.is_empty() && instance_id.len() <= 128);
    assert!(hparams["client"]["pid"].as_u64().unwrap_or(0) >= 1);
    assert_eq!(hparams["features"], json!(["scm_rights"]));
    assert_eq!(
        hparams["capabilities"],
        json!(["commands", "events.emit", "state.publish"])
    );
    write_json_frame(
        server,
        &json!({ "type": "res", "id": hello["id"], "ok": true, "result": {} }),
    )
    .await?;

    // 2. Expect service.register with odd client req.id (3), all 13 tools, and valid v2 manifest
    let reg = read_json_frame(server)
        .await?
        .ok_or("missing service.register frame")?;
    assert_eq!(reg.get("type"), Some(&json!("req")));
    let reg_id = reg["id"].as_u64().ok_or("service.register missing numeric id")?;
    assert!(reg_id > hello_id && reg_id % 2 == 1, "client req.id must be strictly odd: {reg_id}");
    assert_eq!(reg.get("method"), Some(&json!("service.register")));
    assert_eq!(
        reg["params"]["capabilities"],
        json!(["commands", "events.emit", "state.publish"])
    );
    let cmds = reg["params"]["abilities"]["commands"]
        .as_array()
        .ok_or("missing abilities.commands")?;
    assert_eq!(cmds.len(), 13);
    let cmd_names: Vec<&str> = cmds.iter().filter_map(|c| c["name"].as_str()).collect();
    assert_eq!(cmd_names, PRINT_TOOL_NAMES);
    for cmd in cmds {
        let name = cmd["name"].as_str().ok_or("command missing name")?;
        let risk = cmd["risk_tier"].as_str().ok_or("command missing risk_tier")?;
        assert!(
            matches!(risk, "read_only" | "write" | "privileged" | "physical"),
            "invalid risk_tier '{risk}' on {name}"
        );
        if matches!(
            name,
            "print.list_printers"
                | "print.get_status"
                | "print.get_camera_frame"
                | "print.list_models"
                | "print.list_profiles"
        ) {
            assert_eq!(risk, "read_only", "{name} must be read_only");
        }
        if matches!(
            name,
            "print.start_job" | "print.cancel_job" | "print.set_temperatures"
        ) {
            assert_eq!(risk, "physical", "{name} must be physical");
        }
    }
    let surfaces = reg["params"]["abilities"]["surfaces"]
        .as_array()
        .ok_or("missing abilities.surfaces")?;
    assert_eq!(surfaces.len(), 1);
    assert_eq!(surfaces[0]["surface"], json!("print"));
    assert_eq!(surfaces[0]["path"], json!("view"));

    write_json_frame(
        server,
        &json!({ "type": "res", "id": reg["id"], "ok": true, "result": {} }),
    )
    .await?;

    // 3. Expect initial state.publish notify on print.status
    let state_pub = read_json_frame(server)
        .await?
        .ok_or("missing state.publish frame")?;
    assert_eq!(state_pub.get("type"), Some(&json!("notify")));
    assert_eq!(state_pub.get("method"), Some(&json!("state.publish")));
    assert_eq!(state_pub["params"]["service_id"], json!(PRINT_SERVICE_ID));
    assert_eq!(state_pub["params"]["key"], json!(PRINT_STATUS_STATE_KEY));

    Ok((hello, reg, state_pub))
}

/// Sends a `service.call` and collects any interleaved `state.publish` notifications while waiting
/// for the correlated `res` frame.
async fn send_service_call_raw(
    server: &mut UnixStream,
    id: u64,
    action: &str,
    arguments: Value,
    observed_publishes: &mut Vec<Value>,
) -> Result<Value, Box<dyn std::error::Error>> {
    write_json_frame(
        server,
        &json!({
            "type": "req",
            "id": id,
            "method": "service.call",
            "params": {
                "service_id": PRINT_SERVICE_ID,
                "action": action,
                "arguments": arguments,
            }
        }),
    )
    .await?;

    loop {
        let frame = read_json_frame(server)
            .await?
            .ok_or("EOF waiting for service.call response")?;
        if frame.get("method") == Some(&json!("state.publish")) {
            if frame.get("type") == Some(&json!("req")) {
                write_json_frame(
                    server,
                    &json!({ "type": "res", "id": frame["id"], "ok": true, "result": {} }),
                )
                .await?;
            }
            observed_publishes.push(frame);
            continue;
        }
        if frame.get("type") == Some(&json!("res")) && frame.get("id") == Some(&json!(id)) {
            return Ok(frame);
        }
    }
}

async fn send_service_call(
    server: &mut UnixStream,
    id: u64,
    action: &str,
    arguments: Value,
    observed_publishes: &mut Vec<Value>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let resp = send_service_call_raw(server, id, action, arguments, observed_publishes).await?;
    assert_eq!(
        resp.get("ok"),
        Some(&Value::Bool(true)),
        "action '{action}' failed: {resp}"
    );
    Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

#[tokio::test]
async fn full_owod_session_prints_benchy_in_green_and_publishes_live_state()
-> Result<(), Box<dyn std::error::Error>> {
    let base = unique_temp_dir("owo-printd-e2e");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;

    let models_dir = base.join("models");
    let models = ModelLibrary::open(models_dir)?;

    let printer = Arc::new(MockPrinterBackend::new(sample_telemetry()));
    let mut svc = PrintService::new(models);
    svc.register_printer(PrinterEntry {
        id: "h2c-lab".to_owned(),
        name: "Bambu H2C".to_owned(),
        model: "h2c".to_owned(),
        backend: Arc::clone(&printer) as Arc<dyn PrinterBackend>,
    });
    svc.set_profiles_dir(base.join("profiles/h2c"));
    svc.set_slicer(Arc::new(MockSlicer));
    let svc = Arc::new(svc);

    let (mut server, client) = UnixStream::pair()?;

    let svc_for_daemon = Arc::clone(&svc);
    let daemon_task = tokio::spawn(async move { run_daemon_session(client, svc_for_daemon).await });

    let _ = perform_and_verify_handshake(&mut server).await?;

    let mut live_publishes = Vec::new();

    // 4. "Print the Benchy boat in green" workflow over service.call (even server req IDs):
    let models_res = send_service_call(
        &mut server,
        10,
        "print.list_models",
        json!({ "query": "benchy" }),
        &mut live_publishes,
    )
    .await?;
    let found_models = models_res["models"].as_array().ok_or("missing models")?;
    assert_eq!(found_models.len(), 1);
    assert_eq!(found_models[0]["name"], json!("3DBenchy.stl"));

    let status_res = send_service_call(
        &mut server,
        12,
        "print.get_status",
        json!({}),
        &mut live_publishes,
    )
    .await?;
    assert_eq!(status_res["device_id"], json!("h2c-lab"));
    assert_eq!(status_res["state"], json!("idle"));

    let sliced_out_path = base.join("benchy_green.gcode.3mf");
    let slice_res = send_service_call(
        &mut server,
        14,
        "print.slice",
        json!({
            "model": "benchy",
            "color": "green",
            "material": "PLA",
            "output_path": sliced_out_path.display().to_string(),
        }),
        &mut live_publishes,
    )
    .await?;
    assert_eq!(slice_res["matched_tray"]["ams_id"], json!(0));
    assert_eq!(slice_res["matched_tray"]["slot_id"], json!(0));
    let sliced_file = slice_res["output_path"]
        .as_str()
        .ok_or("missing output_path")?
        .to_owned();

    let start_res = send_service_call(
        &mut server,
        16,
        "print.start_job",
        json!({
            "file": sliced_file,
            "plate_index": 1,
            "ams_id": 0,
            "slot_id": 0,
        }),
        &mut live_publishes,
    )
    .await?;
    assert_eq!(start_res["status"], json!("started"));

    let pause_res = send_service_call(
        &mut server,
        18,
        "print.pause_job",
        json!({}),
        &mut live_publishes,
    )
    .await?;
    assert_eq!(pause_res["status"], json!("paused"));

    let resume_res = send_service_call(
        &mut server,
        20,
        "print.resume_job",
        json!({}),
        &mut live_publishes,
    )
    .await?;
    assert_eq!(resume_res["status"], json!("resumed"));

    let cancel_res = send_service_call(
        &mut server,
        22,
        "print.cancel_job",
        json!({}),
        &mut live_publishes,
    )
    .await?;
    assert_eq!(cancel_res["status"], json!("cancelled"));

    // Verify canonical SCREAMING_SNAKE_CASE error codes (INVALID_PARAMS, METHOD_NOT_FOUND, UNAVAILABLE).
    let invalid_resp = send_service_call_raw(
        &mut server,
        24,
        "print.set_speed",
        json!({ "speed": "warp9" }),
        &mut live_publishes,
    )
    .await?;
    assert_eq!(invalid_resp["ok"], json!(false));
    assert_eq!(invalid_resp["error"]["code"], json!("INVALID_PARAMS"));

    let unknown_action_resp = send_service_call_raw(
        &mut server,
        26,
        "print.no_such_action",
        json!({}),
        &mut live_publishes,
    )
    .await?;
    assert_eq!(unknown_action_resp["ok"], json!(false));
    assert_eq!(unknown_action_resp["error"]["code"], json!("METHOD_NOT_FOUND"));

    let missing_printer_resp = send_service_call_raw(
        &mut server,
        28,
        "print.get_status",
        json!({ "printer_id": "nonexistent-printer" }),
        &mut live_publishes,
    )
    .await?;
    assert_eq!(missing_printer_resp["ok"], json!(false));
    assert!(
        matches!(
            missing_printer_resp["error"]["code"].as_str(),
            Some("UNAVAILABLE" | "INVALID_PARAMS")
        ),
        "unexpected error code for missing printer: {missing_printer_resp}"
    );

    // Unsupported inbound top-level method -> METHOD_NOT_FOUND
    write_json_frame(
        &mut server,
        &json!({
            "type": "req",
            "id": 30,
            "method": "bogus.method",
            "params": {}
        }),
    )
    .await?;
    let bogus_resp = loop {
        let frame = read_json_frame(&mut server)
            .await?
            .ok_or("EOF waiting for bogus.method response")?;
        if frame.get("method") == Some(&json!("state.publish")) {
            live_publishes.push(frame);
            continue;
        }
        if frame.get("type") == Some(&json!("res")) && frame.get("id") == Some(&json!(30)) {
            break frame;
        }
    };
    assert_eq!(bogus_resp["ok"], json!(false));
    assert_eq!(bogus_resp["error"]["code"], json!("METHOD_NOT_FOUND"));

    // Push an out-of-band printer telemetry update and verify the daemon proactively emits state.publish.
    let mut updated = sample_telemetry();
    updated.gcode_state = GcodeState::Running;
    updated.print_percent = Some(77);
    updated.layer_num = Some(150);
    updated.total_layer_num = Some(200);
    printer.push_telemetry(updated);

    let pushed = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let frame = read_json_frame(&mut server)
                .await?
                .ok_or_else(|| io_other("EOF waiting for live state.publish"))?;
            if frame.get("method") == Some(&json!("state.publish"))
                && frame["params"]["payload"]["progress_pct"] == json!(77)
            {
                return Ok::<Value, Box<dyn std::error::Error>>(frame);
            }
        }
    })
    .await??;
    assert_eq!(pushed["params"]["service_id"], json!(PRINT_SERVICE_ID));
    assert_eq!(pushed["params"]["key"], json!(PRINT_STATUS_STATE_KEY));
    assert_eq!(pushed["params"]["payload"]["state"], json!("printing"));
    assert_eq!(pushed["params"]["payload"]["progress_pct"], json!(77));
    assert_eq!(pushed["params"]["payload"]["layer_current"], json!(150));

    // Close server to cleanly terminate the daemon session.
    drop(server);
    daemon_task.await??;

    // Verify mock printer observed upload + StartProjectFile -> Pause -> Resume -> Stop.
    assert_eq!(printer.recorded_uploads(), vec!["benchy_green.gcode.3mf"]);
    let cmds = printer.recorded_commands();
    assert_eq!(cmds.len(), 4);
    assert!(matches!(cmds[0], PrinterCommand::StartProjectFile(_)));
    assert_eq!(cmds[1], PrinterCommand::Pause);
    assert_eq!(cmds[2], PrinterCommand::Resume);
    assert_eq!(cmds[3], PrinterCommand::Stop);

    let _ = fs::remove_dir_all(&base);
    Ok(())
}

fn io_other(msg: &str) -> Box<dyn std::error::Error> {
    Box::new(std::io::Error::other(msg.to_owned()))
}

#[tokio::test]
async fn daemon_reconnects_after_owod_socket_drop() -> Result<(), Box<dyn std::error::Error>> {
    let base = unique_temp_dir("owo-printd-reconnect");
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;
    let sock_path = base.join("owod.sock");

    let models = ModelLibrary::open(base.join("models"))?;
    let printer = Arc::new(MockPrinterBackend::new(sample_telemetry()));
    let mut svc = PrintService::new(models);
    svc.register_printer(PrinterEntry {
        id: "h2c-lab".to_owned(),
        name: "Bambu H2C".to_owned(),
        model: "h2c".to_owned(),
        backend: Arc::clone(&printer) as Arc<dyn PrinterBackend>,
    });
    let svc = Arc::new(svc);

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

    // Session 1: accept, handshake, then drop the server socket to simulate owod restart.
    let (mut conn1, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    let (hello1, _, _) = perform_and_verify_handshake(&mut conn1).await?;
    drop(conn1);

    // Session 2: daemon must automatically reconnect and complete handshake again.
    let (mut conn2, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept()).await??;
    let (hello2, _, _) = perform_and_verify_handshake(&mut conn2).await?;
    assert_eq!(hello1["params"]["role"], json!("product"));
    assert_eq!(hello2["params"]["role"], json!("product"));
    assert_ne!(
        hello1["params"]["client"]["instance_id"],
        hello2["params"]["client"]["instance_id"]
    );

    // Trigger graceful shutdown and verify clean Ok(()) return.
    let _ = shutdown_tx.send(true);
    tokio::time::timeout(Duration::from_secs(2), daemon_task).await???;
    drop(conn2);
    drop(listener);
    let _ = fs::remove_dir_all(&base);
    Ok(())
}

#[tokio::test]
async fn daemon_binary_exits_gracefully_on_sigterm() -> Result<(), Box<dyn std::error::Error>> {
    let base = unique_temp_dir("owo-printd-sigterm");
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
    let _ = perform_and_verify_handshake(&mut conn).await?;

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
    assert_eq!(manifest["launch"]["keep_alive"], json!({ "SuccessfulExit": false }));
    assert!(
        manifest["launch"].get("associated_bundle_identifiers").is_none(),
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
