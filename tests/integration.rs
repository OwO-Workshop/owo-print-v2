// SPDX-License-Identifier: Apache-2.0

//! Tier 2 integration test exercising the full `owod` `AF_UNIX` `hello` -> `service.register`
//! -> `state.publish` -> `service.call` dispatch loop for `"Print the Benchy boat in green"`
//! (`list_models` -> `get_status` -> `slice` with `color: "green"` -> `start_job` -> `pause_job`
//! -> `resume_job` -> `cancel_job`) against a mock printer & mock slicer.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use owo_printd::core::backend::{CameraFrameStream, PrinterBackend, ProgressCallback};
use owo_printd::core::domain::{
    AmsUnit, FilamentTray, GcodeState, NozzleState, PrinterCommand, PrinterTelemetry, UploadTarget,
    UploadedProjectFile,
};
use owo_printd::core::error::PrintError;
use owo_printd::daemon::{read_json_frame, run_daemon_session, write_json_frame};
use owo_printd::models::ModelLibrary;
use owo_printd::service::{
    PRINT_SERVICE_ID, PRINT_STATUS_STATE_KEY, PRINT_TOOL_NAMES, PrintService, PrinterEntry,
};
use owo_printd::slicer::{
    ModelInfo, SliceOutput, SliceRequest, SlicedArchiveManifest, SlicerBackend, SlicerError,
    SlicerKind, SlicerProbe,
};
use serde_json::{Value, json};
use tokio::net::UnixStream;
use tokio::sync::watch;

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
        // Write a tiny placeholder file so `start_job` can open and upload it.
        fs::write(&request.output_path, b"PK\x03\x04mock-sliced-benchy")?;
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

async fn send_service_call(
    server: &mut UnixStream,
    id: u64,
    action: &str,
    arguments: Value,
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
    let resp = read_json_frame(server)
        .await?
        .ok_or("EOF waiting for service.call response")?;
    assert_eq!(
        resp.get("ok"),
        Some(&Value::Bool(true)),
        "action '{action}' failed: {resp}"
    );
    Ok(resp.get("result").cloned().unwrap_or(Value::Null))
}

#[tokio::test]
async fn full_owod_session_prints_benchy_in_green_end_to_end()
-> Result<(), Box<dyn std::error::Error>> {
    let base = std::env::temp_dir().join(format!("owo-printd-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base)?;

    let models_dir = base.join("models");
    let models = ModelLibrary::open(models_dir)?;

    let initial_telemetry = PrinterTelemetry {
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
    };

    let printer = Arc::new(MockPrinterBackend::new(initial_telemetry));
    let mut svc = PrintService::new(models);
    svc.register_printer(PrinterEntry {
        id: "h2c-lab".to_owned(),
        name: "Bambu H2C".to_owned(),
        model: "h2c".to_owned(),
        backend: Arc::clone(&printer) as Arc<dyn PrinterBackend>,
    });
    svc.set_slicer(Arc::new(MockSlicer));
    let svc = Arc::new(svc);

    let (mut server, client) = UnixStream::pair()?;

    let svc_for_daemon = Arc::clone(&svc);
    let daemon_task = tokio::spawn(async move { run_daemon_session(client, svc_for_daemon).await });

    // 1. Expect hello
    let hello = read_json_frame(&mut server)
        .await?
        .ok_or("missing hello frame")?;
    assert_eq!(hello.get("method"), Some(&json!("hello")));
    write_json_frame(
        &mut server,
        &json!({ "type": "res", "id": hello["id"], "ok": true, "result": {} }),
    )
    .await?;

    // 2. Expect service.register with all 13 tools
    let reg = read_json_frame(&mut server)
        .await?
        .ok_or("missing service.register frame")?;
    assert_eq!(reg.get("method"), Some(&json!("service.register")));
    let cmds = reg["params"]["abilities"]["commands"]
        .as_array()
        .ok_or("missing abilities.commands")?;
    assert_eq!(cmds.len(), 13);
    let cmd_names: Vec<&str> = cmds.iter().filter_map(|c| c["name"].as_str()).collect();
    assert_eq!(cmd_names, PRINT_TOOL_NAMES);
    write_json_frame(
        &mut server,
        &json!({ "type": "res", "id": reg["id"], "ok": true, "result": {} }),
    )
    .await?;

    // 3. Expect state.publish on print.status
    let state_pub = read_json_frame(&mut server)
        .await?
        .ok_or("missing state.publish frame")?;
    assert_eq!(state_pub.get("method"), Some(&json!("state.publish")));
    assert_eq!(state_pub["params"]["key"], json!(PRINT_STATUS_STATE_KEY));
    write_json_frame(
        &mut server,
        &json!({ "type": "res", "id": state_pub["id"], "ok": true, "result": {} }),
    )
    .await?;

    // 4. "Print the Benchy boat in green" workflow over service.call:
    //    list_models -> get_status -> slice(color: "green") -> start_job -> pause_job -> resume_job -> cancel_job
    let models_res = send_service_call(
        &mut server,
        10,
        "print.list_models",
        json!({ "query": "benchy" }),
    )
    .await?;
    let found_models = models_res["models"].as_array().ok_or("missing models")?;
    assert_eq!(found_models.len(), 1);
    assert_eq!(found_models[0]["name"], json!("3DBenchy.stl"));

    let status_res = send_service_call(&mut server, 11, "print.get_status", json!({})).await?;
    assert_eq!(status_res["device_id"], json!("h2c-lab"));
    assert_eq!(status_res["state"], json!("idle"));

    let sliced_out_path = base.join("benchy_green.gcode.3mf");
    let slice_res = send_service_call(
        &mut server,
        12,
        "print.slice",
        json!({
            "model": "benchy",
            "color": "green",
            "material": "PLA",
            "output_path": sliced_out_path.display().to_string(),
        }),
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
        13,
        "print.start_job",
        json!({
            "file": sliced_file,
            "plate_index": 1,
            "ams_id": 0,
            "slot_id": 0,
        }),
    )
    .await?;
    assert_eq!(start_res["status"], json!("started"));

    let pause_res = send_service_call(&mut server, 14, "print.pause_job", json!({})).await?;
    assert_eq!(pause_res["status"], json!("paused"));

    let resume_res = send_service_call(&mut server, 15, "print.resume_job", json!({})).await?;
    assert_eq!(resume_res["status"], json!("resumed"));

    let cancel_res = send_service_call(&mut server, 16, "print.cancel_job", json!({})).await?;
    assert_eq!(cancel_res["status"], json!("cancelled"));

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
