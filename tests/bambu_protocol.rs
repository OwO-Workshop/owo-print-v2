// SPDX-License-Identifier: Apache-2.0

//! Regression and local mock TLS protocol tests for Bambu Lab H2C MQTT (`:8883`)
//! and Implicit FTPS (`:990`).

use owo_printd::bambu::{
    ReportOutcome, apply_report_patch, build_command_json, resolve_upload_paths,
};
use owo_printd::core::{
    AmsMapping, AmsSlotRef, AmsUnit, FilamentTray, PrintError, PrinterCommand, PrinterModel,
    PrinterTelemetry, ProjectFileRequest, UploadTarget, VortekHolderPosition, VortekHolderState,
};
use serde_json::json;

fn sample_h2c_telemetry() -> PrinterTelemetry {
    PrinterTelemetry {
        ams_units: vec![AmsUnit {
            id: 0,
            humidity_level: Some(2),
            temp_c: Some(24.0),
            trays: vec![FilamentTray {
                id: 0,
                material: Some("PLA".to_owned()),
                color_rgba: Some("00AE42FF".to_owned()),
                remain_percent: Some(85),
                nozzle_temp_min_c: Some(190),
                nozzle_temp_max_c: Some(230),
                bed_temp_c: Some(60),
                tag_uid: None,
            }],
        }],
        ..PrinterTelemetry::default()
    }
}

#[test]
fn project_file_json_snapshot_matches_h2c_spec() -> Result<(), PrintError> {
    let telem = sample_h2c_telemetry();
    let req = ProjectFileRequest {
        file: "benchy.gcode.3mf".to_owned(),
        plate_index: 1,
        use_ams: true,
        ams_mapping: Some(AmsMapping::from_slot_refs(vec![AmsSlotRef {
            ams_id: 0,
            slot_id: 0,
        }])?),
        bed_leveling: true,
        flow_calibration: false,
        vibration_calibration: false,
        layer_inspect: false,
        timelapse: false,
    };

    let payload = build_command_json(
        &PrinterCommand::StartProjectFile(req),
        7,
        &PrinterModel::H2C,
        Some(&telem),
    )?;
    let expected = json!({
        "print": {
            "sequence_id": "7",
            "command": "project_file",
            "file": "benchy.gcode.3mf",
            "url": "ftp:///benchy.gcode.3mf",
            "param": "Metadata/plate_1.gcode",
            "profile_id": "0",
            "project_id": "0",
            "subtask_id": "0",
            "task_id": "0",
            "subtask_name": "benchy.gcode.3mf",
            "md5": "",
            "use_ams": true,
            "ams_mapping": [0],
            "ams_mapping2": [{ "ams_id": 0, "slot_id": 0 }],
            "bed_levelling": true,
            "flow_cali": false,
            "vibration_cali": false,
            "layer_inspect": false,
            "timelapse": false,
            "bed_type": "auto"
        }
    });
    assert_eq!(payload, expected);
    assert!(payload["print"].get("bed_leveling").is_none());
    Ok(())
}

#[test]
fn project_file_url_aligns_with_ftps_resolve_upload_paths() -> Result<(), PrintError> {
    let root_upload = resolve_upload_paths(&UploadTarget {
        remote_filename: "benchy.gcode.3mf".to_owned(),
        remote_dir: None,
    })?;
    assert_eq!(root_upload.remote_path, "/benchy.gcode.3mf");
    assert_eq!(root_upload.project_url, "ftp:///benchy.gcode.3mf");

    let cache_upload = resolve_upload_paths(&UploadTarget {
        remote_filename: "benchy.gcode.3mf".to_owned(),
        remote_dir: Some("cache".to_owned()),
    })?;
    assert_eq!(cache_upload.remote_path, "/cache/benchy.gcode.3mf");
    assert_eq!(cache_upload.project_url, "ftp:///cache/benchy.gcode.3mf");

    for (input, expected_url, expected_file) in [
        (
            "benchy.gcode.3mf",
            "ftp:///benchy.gcode.3mf",
            "benchy.gcode.3mf",
        ),
        (
            "/benchy.gcode.3mf",
            "ftp:///benchy.gcode.3mf",
            "benchy.gcode.3mf",
        ),
        (
            "ftp:///benchy.gcode.3mf",
            "ftp:///benchy.gcode.3mf",
            "benchy.gcode.3mf",
        ),
        (
            "cache/benchy.gcode.3mf",
            "ftp:///cache/benchy.gcode.3mf",
            "benchy.gcode.3mf",
        ),
        (
            "/cache/benchy.gcode.3mf",
            "ftp:///cache/benchy.gcode.3mf",
            "benchy.gcode.3mf",
        ),
        (
            "ftp:///cache/benchy.gcode.3mf",
            "ftp:///cache/benchy.gcode.3mf",
            "benchy.gcode.3mf",
        ),
        (
            "file:///mnt/sdcard/benchy.gcode.3mf",
            "file:///mnt/sdcard/benchy.gcode.3mf",
            "benchy.gcode.3mf",
        ),
    ] {
        let payload = build_command_json(
            &PrinterCommand::StartProjectFile(ProjectFileRequest {
                file: input.to_owned(),
                plate_index: 1,
                use_ams: false,
                ams_mapping: None,
                bed_leveling: false,
                flow_calibration: false,
                vibration_calibration: false,
                layer_inspect: false,
                timelapse: false,
            }),
            1,
            &PrinterModel::H2C,
            None,
        )?;
        assert_eq!(payload["print"]["url"], json!(expected_url), "input={input}");
        assert_eq!(
            payload["print"]["file"],
            json!(expected_file),
            "input={input}"
        );
    }
    Ok(())
}

#[test]
fn h2c_device_extruder_state_bitmask_and_vortek_parsing() -> Result<(), PrintError> {
    let packed_right: u64 = (220 << 16) | 215;
    let packed_left: u64 = (210 << 16) | 205;
    // total_extder_count = 2 (bits 0..3), current_extder_id = 1 (bits 4..7) => 0x0012 = 18
    let full = format!(
        r#"{{
            "print": {{
                "command": "push_status",
                "gcode_state": "RUNNING",
                "device": {{
                    "extruder": {{
                        "state": 18,
                        "info": [
                            {{ "id": 0, "temp": {packed_right} }},
                            {{ "id": 1, "temp": {packed_left} }}
                        ]
                    }},
                    "nozzle": {{
                        "info": [
                            {{ "id": 0, "type": "HS01", "diameter": 0.4 }},
                            {{ "id": 1, "type": "HS02", "diameter": 0.6 }}
                        ]
                    }},
                    "vortek": {{
                        "holder_state": "Locking hotend",
                        "holder_position": "Position B",
                        "slots": [
                            {{ "slot": 1, "nozzle_type": "HS01", "nozzle_diameter_mm": 0.4, "status": "docked" }},
                            {{ "slot": 6, "nozzle_type": "HS02", "nozzle_diameter_mm": 0.6, "status": "mounted" }}
                        ]
                    }}
                }}
            }}
        }}"#
    );

    let ReportOutcome::TelemetryUpdated(t1) = apply_report_patch(None, full.as_bytes())? else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert_eq!(t1.active_extruder, Some(1));
    assert_eq!(t1.nozzles.len(), 2);
    assert!(!t1.nozzles[0].is_active);
    assert!(t1.nozzles[1].is_active);
    assert_eq!(t1.nozzles[0].temp_c, 215.0);
    assert_eq!(t1.nozzles[0].target_temp_c, 220.0);
    assert_eq!(t1.nozzles[1].temp_c, 205.0);
    assert_eq!(t1.nozzles[1].target_temp_c, 210.0);
    assert_eq!(t1.nozzles[1].nozzle_type, "HS02");
    assert_eq!(t1.nozzles[1].nozzle_diameter_mm, 0.6);
    let vortek = t1
        .vortek
        .as_ref()
        .ok_or_else(|| PrintError::ProtocolError("missing vortek state".to_owned()))?;
    assert_eq!(vortek.holder_state, VortekHolderState::LockingHotend);
    assert_eq!(vortek.holder_position, VortekHolderPosition::PositionB);
    assert_eq!(vortek.slots.len(), 2);

    // Sparse delta switching active extruder back to 0: total = 2, current = 0 => 0x0002 = 2
    let switch_delta = br#"{"print":{"command":"push_status","device":{"extruder":{"state":2}}}}"#;
    let ReportOutcome::TelemetryUpdated(t2) = apply_report_patch(Some(&t1), switch_delta)? else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert_eq!(t2.active_extruder, Some(0));
    assert!(t2.nozzles[0].is_active);
    assert!(!t2.nozzles[1].is_active);
    assert_eq!(t2.nozzles[1].temp_c, 205.0);

    // Invalid/sentinel bitmask (current = 0xF >= total = 2 => 0xF2) must not clobber active_extruder.
    let sentinel_delta =
        br#"{"print":{"command":"push_status","device":{"extruder":{"state":242}}}}"#;
    let ReportOutcome::TelemetryUpdated(t3) = apply_report_patch(Some(&t2), sentinel_delta)? else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert_eq!(t3.active_extruder, Some(0));

    // Zero total_extder_count (state = 0) must not clobber active_extruder.
    let zero_delta = br#"{"print":{"command":"push_status","device":{"extruder":{"state":0}}}}"#;
    let ReportOutcome::TelemetryUpdated(t4) = apply_report_patch(Some(&t1), zero_delta)? else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert_eq!(t4.active_extruder, Some(1));

    // Explicit top-level active_extruder takes precedence over device.extruder.state.
    let explicit =
        br#"{"print":{"command":"push_status","active_extruder":0,"device":{"extruder":{"state":18}}}}"#;
    let ReportOutcome::TelemetryUpdated(t5) = apply_report_patch(Some(&t1), explicit)? else {
        return Err(PrintError::ProtocolError(
            "expected TelemetryUpdated".to_owned(),
        ));
    };
    assert_eq!(t5.active_extruder, Some(0));
    Ok(())
}

#[test]
fn command_ack_failed_and_numeric_err_code_parsing() -> Result<(), PrintError> {
    let failed_text = br#"{"print":{"command":"project_file","sequence_id":"9","result":"FAILED","reason":"file not found"}}"#;
    let outcome = apply_report_patch(None, failed_text)?;
    assert!(outcome.is_failed_ack());
    assert_eq!(
        outcome,
        ReportOutcome::CommandAck {
            command: Some("project_file".to_owned()),
            sequence_id: Some("9".to_owned()),
            result: "FAILED".to_owned(),
            reason: Some("file not found".to_owned()),
        }
    );

    let failed_code = br#"{"print":{"command":"project_file","sequence_id":10,"result":"FAIL","err_code":84033537}}"#;
    let outcome_code = apply_report_patch(None, failed_code)?;
    assert!(outcome_code.is_failed_ack());
    assert_eq!(
        outcome_code,
        ReportOutcome::CommandAck {
            command: Some("project_file".to_owned()),
            sequence_id: Some("10".to_owned()),
            result: "FAIL".to_owned(),
            reason: Some("err_code=84033537".to_owned()),
        }
    );

    let ok_ack = br#"{"print":{"command":"pause","sequence_id":"11","result":"SUCCESS"}}"#;
    let outcome_ok = apply_report_patch(None, ok_ack)?;
    assert!(!outcome_ok.is_failed_ack());
    Ok(())
}

#[cfg(feature = "test-loopback")]
mod loopback_mocks {
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use owo_printd::bambu::{
        BambuCameraConfig, BambuFtpsConfig, BambuFtpsUploader, BambuLanBackend, BambuMqttClient,
        BambuMqttConfig, MqttSessionError, lan_crypto_provider, sha256_hex,
    };
    use owo_printd::core::{
        AccessCode, AmsMapping, AmsSlotRef, CameraProtocol, CredentialStore,
        InMemoryCredentialStore, LanGuard, PrintError, PrinterBackend, PrinterCommand,
        PrinterModel, ProjectFileRequest, UploadTarget,
    };
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::server::ServerSessionMemoryCache;
    use rustls::{HandshakeKind, ProtocolVersion, ServerConfig};
    use serde_json::{Value, json};
    use sha2::{Digest, Sha256};
    use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::sync::mpsc;
    use tokio::time::{sleep, timeout};
    use tokio_rustls::TlsAcceptor;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    const TEST_SERIAL: &str = "01P00A450100001";
    const TEST_ACCESS_CODE: &str = "12345678";

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    struct TestTlsMaterial {
        acceptor: TlsAcceptor,
        cert_sha256: String,
    }

    fn generate_loopback_tls() -> TestResult<TestTlsMaterial> {
        let certified = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])?;
        let cert_der: CertificateDer<'static> = certified.cert.der().clone();
        let cert_sha256 = sha256_hex(cert_der.as_ref());
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));

        // Offer BOTH TLS 1.2 and TLS 1.3 on the server so the FTPS test proves the client
        // explicitly pins TLS 1.2 for vsftpd session reuse compatibility.
        let mut server_cfg = ServerConfig::builder_with_provider(lan_crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        server_cfg.session_storage = ServerSessionMemoryCache::new(32);

        Ok(TestTlsMaterial {
            acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
            cert_sha256,
        })
    }

    fn build_minimal_3mf_bytes(plate_gcode_len: usize) -> TestResult<Vec<u8>> {
        let mut buf = std::io::Cursor::new(Vec::new());
        let mut writer = ZipWriter::new(&mut buf);
        let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
        writer.start_file("Metadata/plate_1.gcode", opts)?;
        let gcode_line = b"G1 X10 Y10 E0.1 ; benchy\n";
        let mut written = 0usize;
        while written < plate_gcode_len {
            let take = gcode_line.len().min(plate_gcode_len - written);
            writer.write_all(&gcode_line[..take])?;
            written += take;
        }
        writer.finish()?;
        Ok(buf.into_inner())
    }

    fn test_credentials() -> TestResult<Arc<InMemoryCredentialStore>> {
        let store = Arc::new(InMemoryCredentialStore::new());
        store.set_access_code(TEST_SERIAL, &AccessCode::parse(TEST_ACCESS_CODE)?)?;
        Ok(store)
    }

    #[derive(Debug, Clone, Copy)]
    enum StorCloseMode {
        Graceful,
        AbruptTcpCloseThen226,
        AbruptTcpCloseThen426,
    }

    #[derive(Debug, Clone)]
    struct FtpsObserved {
        control_protocol: Option<ProtocolVersion>,
        data_protocol: Option<ProtocolVersion>,
        data_resumed: bool,
        stor_path: String,
        received_bytes: Vec<u8>,
    }

    async fn spawn_mock_ftps_server(
        acceptor: TlsAcceptor,
        expected_upload_len: usize,
        close_mode: StorCloseMode,
    ) -> TestResult<(u16, tokio::task::JoinHandle<TestResult<FtpsObserved>>)> {
        let ctrl_listener = TcpListener::bind("127.0.0.1:0").await?;
        let ctrl_port = ctrl_listener.local_addr()?.port();

        let task = tokio::spawn(async move {
            let (ctrl_tcp, _) = ctrl_listener.accept().await?;
            let ctrl_tls = acceptor.accept(ctrl_tcp).await?;
            let control_protocol = ctrl_tls.get_ref().1.protocol_version();
            let mut ctrl = BufReader::new(ctrl_tls);

            ctrl.get_mut()
                .write_all(b"220 Bambu Lab H2C Mock vsftpd\r\n")
                .await?;
            ctrl.get_mut().flush().await?;

            let mut data_listener: Option<TcpListener> = None;
            let mut data_protocol = None;
            let mut data_resumed = false;
            let mut stor_path = String::new();
            let mut received_bytes = Vec::new();

            loop {
                let mut line = String::new();
                let n = ctrl.read_line(&mut line).await?;
                if n == 0 {
                    break;
                }
                let trimmed = line.trim_end_matches(['\r', '\n']);

                if trimmed.starts_with("USER ") {
                    ctrl.get_mut().write_all(b"331 Please specify the password.\r\n").await?;
                } else if trimmed == format!("PASS {TEST_ACCESS_CODE}") {
                    ctrl.get_mut().write_all(b"230 Login successful.\r\n").await?;
                } else if trimmed == "PBSZ 0" || trimmed == "PROT P" || trimmed == "TYPE I" {
                    ctrl.get_mut().write_all(b"200 Command okay.\r\n").await?;
                } else if trimmed == "PASV" {
                    let dl = TcpListener::bind("127.0.0.1:0").await?;
                    let p = dl.local_addr()?.port();
                    let p1 = p >> 8;
                    let p2 = p & 0xFF;
                    data_listener = Some(dl);
                    let reply = format!("227 Entering Passive Mode (127,0,0,1,{p1},{p2}).\r\n");
                    ctrl.get_mut().write_all(reply.as_bytes()).await?;
                } else if let Some(path) = trimmed.strip_prefix("STOR ") {
                    stor_path = path.to_owned();
                    let dl = data_listener
                        .take()
                        .ok_or("STOR received without prior PASV")?;
                    ctrl.get_mut()
                        .write_all(b"150 Ok to send data.\r\n")
                        .await?;
                    ctrl.get_mut().flush().await?;

                    let (data_tcp, _) = dl.accept().await?;
                    let mut data_tls = acceptor.accept(data_tcp).await?;
                    data_protocol = data_tls.get_ref().1.protocol_version();
                    data_resumed =
                        data_tls.get_ref().1.handshake_kind() == Some(HandshakeKind::Resumed);

                    if !data_resumed {
                        drop(data_tls);
                        ctrl.get_mut()
                            .write_all(b"522 SSL connection failed: session reuse required\r\n")
                            .await?;
                        ctrl.get_mut().flush().await?;
                        break;
                    }

                    match close_mode {
                        StorCloseMode::Graceful => {
                            data_tls.read_to_end(&mut received_bytes).await?;
                            let _ = data_tls.shutdown().await;
                            ctrl.get_mut()
                                .write_all(b"226 Transfer complete.\r\n")
                                .await?;
                        }
                        StorCloseMode::AbruptTcpCloseThen226 => {
                            received_bytes.resize(expected_upload_len, 0);
                            data_tls.read_exact(&mut received_bytes).await?;
                            // Drop raw TCP without sending TLS close_notify (simulates embedded vsftpd).
                            drop(data_tls);
                            ctrl.get_mut()
                                .write_all(b"226 Transfer complete.\r\n")
                                .await?;
                        }
                        StorCloseMode::AbruptTcpCloseThen426 => {
                            received_bytes.resize(expected_upload_len, 0);
                            data_tls.read_exact(&mut received_bytes).await?;
                            drop(data_tls);
                            ctrl.get_mut()
                                .write_all(b"426 Failure writing network stream.\r\n")
                                .await?;
                            ctrl.get_mut().flush().await?;
                            break;
                        }
                    }
                } else if trimmed == "QUIT" {
                    ctrl.get_mut().write_all(b"221 Goodbye.\r\n").await?;
                    ctrl.get_mut().flush().await?;
                    break;
                } else {
                    ctrl.get_mut().write_all(b"500 Unknown command.\r\n").await?;
                }
                ctrl.get_mut().flush().await?;
            }

            Ok(FtpsObserved {
                control_protocol,
                data_protocol,
                data_resumed,
                stor_path,
                received_bytes,
            })
        });

        Ok((ctrl_port, task))
    }

    #[tokio::test]
    async fn ftps_tls12_session_reuse_and_abrupt_stor_close_with_226_succeeds() -> TestResult {
        let payload = build_minimal_3mf_bytes(96 * 1024)?;
        let expected_sha256 = hex_lower(&Sha256::digest(&payload));

        for (mode, remote_dir, expected_remote_path, expected_url) in [
            (
                StorCloseMode::Graceful,
                Some("cache".to_owned()),
                "/cache/benchy.gcode.3mf",
                "ftp:///cache/benchy.gcode.3mf",
            ),
            (
                StorCloseMode::AbruptTcpCloseThen226,
                None,
                "/benchy.gcode.3mf",
                "ftp:///benchy.gcode.3mf",
            ),
        ] {
            let tls = generate_loopback_tls()?;
            let (port, server_task) =
                spawn_mock_ftps_server(tls.acceptor, payload.len(), mode).await?;

            let tmp_path = std::env::temp_dir().join(format!(
                "owo-printd-ftps-test-{}-{port}.gcode.3mf",
                std::process::id()
            ));
            std::fs::write(&tmp_path, &payload)?;

            let guard = LanGuard::allow_loopback_for_tests();
            let addr = guard.parse_socket_addr(&format!("127.0.0.1:{port}"))?;
            let cfg = BambuFtpsConfig::new(addr, TEST_SERIAL, Some(tls.cert_sha256))?;
            let uploader = BambuFtpsUploader::new(cfg, test_credentials()?)?;

            let uploaded = uploader
                .upload_3mf(
                    &tmp_path,
                    UploadTarget {
                        remote_filename: "benchy.gcode.3mf".to_owned(),
                        remote_dir,
                    },
                    Box::new(|_, _| {}),
                )
                .await?;
            let _ = std::fs::remove_file(&tmp_path);

            let observed = timeout(Duration::from_secs(5), server_task).await???;
            assert_eq!(observed.control_protocol, Some(ProtocolVersion::TLSv1_2));
            assert_eq!(observed.data_protocol, Some(ProtocolVersion::TLSv1_2));
            assert!(
                observed.data_resumed,
                "expected TLS 1.2 session reuse on FTPS data channel"
            );
            assert_eq!(observed.stor_path, expected_remote_path);
            assert_eq!(observed.received_bytes, payload);

            assert_eq!(uploaded.remote_path, expected_remote_path);
            assert_eq!(uploaded.project_url, expected_url);
            assert_eq!(uploaded.bytes_written, payload.len() as u64);
            assert_eq!(uploaded.sha256_hex, expected_sha256);
        }

        Ok(())
    }

    #[tokio::test]
    async fn ftps_abrupt_stor_close_followed_by_426_fails_closed() -> TestResult {
        let payload = build_minimal_3mf_bytes(4 * 1024)?;
        let tls = generate_loopback_tls()?;
        let (port, server_task) = spawn_mock_ftps_server(
            tls.acceptor,
            payload.len(),
            StorCloseMode::AbruptTcpCloseThen426,
        )
        .await?;

        let tmp_path = std::env::temp_dir().join(format!(
            "owo-printd-ftps-426-{}-{port}.gcode.3mf",
            std::process::id()
        ));
        std::fs::write(&tmp_path, &payload)?;

        let guard = LanGuard::allow_loopback_for_tests();
        let addr = guard.parse_socket_addr(&format!("127.0.0.1:{port}"))?;
        let cfg = BambuFtpsConfig::new(addr, TEST_SERIAL, Some(tls.cert_sha256))?;
        let uploader = BambuFtpsUploader::new(cfg, test_credentials()?)?;

        let res = uploader
            .upload_3mf(
                &tmp_path,
                UploadTarget {
                    remote_filename: "benchy.gcode.3mf".to_owned(),
                    remote_dir: None,
                },
                Box::new(|_, _| {}),
            )
            .await;
        let _ = std::fs::remove_file(&tmp_path);

        let _ = timeout(Duration::from_secs(5), server_task).await???;
        let err = res
            .err()
            .ok_or("expected FTPS STOR 426 rejection to fail closed")?;
        match err {
            PrintError::ProtocolError(msg) => {
                assert!(msg.contains("426"), "expected 426 in error message: {msg}");
            }
            other => return Err(format!("expected ProtocolError(426), got {other:?}").into()),
        }
        Ok(())
    }

    // --- Minimal TLS MQTT v3.1.1 mock broker for readiness-barrier & CommandAck tests ---

    #[derive(Clone)]
    struct MockMqttBehavior {
        initial_status_delay: Option<Duration>,
        fail_project_file_ack: bool,
    }

    async fn read_mqtt_packet<R: AsyncRead + Unpin>(
        stream: &mut R,
    ) -> Result<Option<(u8, Vec<u8>)>, std::io::Error> {
        let mut header = [0u8; 1];
        match stream.read_exact(&mut header).await {
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(err) => return Err(err),
        }

        let mut remaining_len: usize = 0;
        let mut multiplier: usize = 1;
        loop {
            let mut byte = [0u8; 1];
            stream.read_exact(&mut byte).await?;
            remaining_len += usize::from(byte[0] & 0x7F) * multiplier;
            if (byte[0] & 0x80) == 0 {
                break;
            }
            multiplier *= 128;
        }

        let mut payload = vec![0u8; remaining_len];
        stream.read_exact(&mut payload).await?;
        Ok(Some((header[0], payload)))
    }

    async fn write_mqtt_publish<W: AsyncWrite + Unpin>(
        stream: &mut W,
        topic: &str,
        body: &[u8],
    ) -> Result<(), std::io::Error> {
        let topic_bytes = topic.as_bytes();
        let remaining_len = 2 + topic_bytes.len() + body.len();
        let mut frame = Vec::with_capacity(5 + remaining_len);
        frame.push(0x30); // PUBLISH, QoS 0
        let mut len = remaining_len;
        loop {
            let mut encoded = (len % 128) as u8;
            len /= 128;
            if len > 0 {
                encoded |= 0x80;
            }
            frame.push(encoded);
            if len == 0 {
                break;
            }
        }
        frame.extend_from_slice(&(topic_bytes.len() as u16).to_be_bytes());
        frame.extend_from_slice(topic_bytes);
        frame.extend_from_slice(body);
        stream.write_all(&frame).await?;
        stream.flush().await
    }

    async fn spawn_mock_mqtt_broker(
        acceptor: TlsAcceptor,
        behavior: MockMqttBehavior,
    ) -> TestResult<(u16, mpsc::Receiver<Value>, tokio::task::JoinHandle<()>)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let (published_tx, published_rx) = mpsc::channel(16);
        let report_topic = format!("device/{TEST_SERIAL}/report");

        let task = tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let Ok(mut tls) = acceptor.accept(tcp).await else {
                return;
            };

            let sent_initial = Arc::new(Mutex::new(false));
            while let Ok(Some((header, payload))) = read_mqtt_packet(&mut tls).await {
                let packet_type = header >> 4;
                match packet_type {
                    1 => {
                        // CONNECT -> CONNACK (accepted)
                        if tls.write_all(&[0x20, 0x02, 0x00, 0x00]).await.is_err()
                            || tls.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    8 => {
                        // SUBSCRIBE -> SUBACK (QoS 0)
                        if payload.len() >= 2 {
                            let suback = [0x90, 0x03, payload[0], payload[1], 0x00];
                            if tls.write_all(&suback).await.is_err() || tls.flush().await.is_err() {
                                break;
                            }
                        }
                    }
                    3 => {
                        // PUBLISH from client
                        if payload.len() < 2 {
                            continue;
                        }
                        let topic_len = usize::from(u16::from_be_bytes([payload[0], payload[1]]));
                        let qos = (header >> 1) & 0x03;
                        let body_start = 2 + topic_len + if qos > 0 { 2 } else { 0 };
                        if body_start > payload.len() {
                            continue;
                        }
                        let Ok(val) = serde_json::from_slice::<Value>(&payload[body_start..])
                        else {
                            continue;
                        };
                        let _ = published_tx.send(val.clone()).await;

                        if val["pushing"]["command"] == "pushall" {
                            let already = sent_initial
                                .lock()
                                .map(|mut g| {
                                    let prev = *g;
                                    *g = true;
                                    prev
                                })
                                .unwrap_or(false);
                            if !already && let Some(delay) = behavior.initial_status_delay {
                                sleep(delay).await;
                                let push_status = json!({
                                    "print": {
                                        "command": "push_status",
                                        "gcode_state": "IDLE",
                                        "device": {
                                            "extruder": {
                                                "state": 18,
                                                "info": [
                                                    { "id": 0, "temp": (220u64 << 16) | 25 },
                                                    { "id": 1, "temp": (210u64 << 16) | 26 }
                                                ]
                                            }
                                        },
                                        "ams": {
                                            "ams": [{
                                                "id": "0",
                                                "tray": [{
                                                    "id": "0",
                                                    "tray_type": "PLA",
                                                    "tray_color": "00AE42FF",
                                                    "remain": 90
                                                }]
                                            }]
                                        }
                                    }
                                });
                                if let Ok(bytes) = serde_json::to_vec(&push_status)
                                    && write_mqtt_publish(&mut tls, &report_topic, &bytes)
                                        .await
                                        .is_err()
                                {
                                    break;
                                }
                            }
                        } else if val["print"]["command"] == "project_file" {
                            let seq = val["print"]["sequence_id"]
                                .as_str()
                                .unwrap_or("0")
                                .to_owned();
                            let ack = if behavior.fail_project_file_ack {
                                json!({
                                    "print": {
                                        "command": "project_file",
                                        "sequence_id": seq,
                                        "result": "FAILED",
                                        "reason": "file not found"
                                    }
                                })
                            } else {
                                json!({
                                    "print": {
                                        "command": "project_file",
                                        "sequence_id": seq,
                                        "result": "SUCCESS"
                                    }
                                })
                            };
                            if let Ok(bytes) = serde_json::to_vec(&ack)
                                && write_mqtt_publish(&mut tls, &report_topic, &bytes)
                                    .await
                                    .is_err()
                            {
                                break;
                            }
                        } else if val["print"]["command"] == "pause" {
                            let seq = val["print"]["sequence_id"]
                                .as_str()
                                .unwrap_or("0")
                                .to_owned();
                            let ack = json!({
                                "print": {
                                    "command": "pause",
                                    "sequence_id": seq,
                                    "result": "SUCCESS"
                                }
                            });
                            if let Ok(bytes) = serde_json::to_vec(&ack)
                                && write_mqtt_publish(&mut tls, &report_topic, &bytes)
                                    .await
                                    .is_err()
                            {
                                break;
                            }
                        }
                    }
                    12 => {
                        // PINGREQ -> PINGRESP
                        if tls.write_all(&[0xD0, 0x00]).await.is_err() || tls.flush().await.is_err()
                        {
                            break;
                        }
                    }
                    14 => break, // DISCONNECT
                    _ => {}
                }
            }
        });

        Ok((port, published_rx, task))
    }

    fn build_loopback_backend(port: u16, cert_sha256: String) -> TestResult<BambuLanBackend> {
        let guard = LanGuard::allow_loopback_for_tests();
        let mqtt_addr = guard.parse_socket_addr(&format!("127.0.0.1:{port}"))?;
        let ftps_addr = guard.parse_socket_addr("127.0.0.1:990")?;
        let cam_addr = guard.parse_socket_addr("127.0.0.1:322")?;

        let mqtt = BambuMqttConfig::new(
            mqtt_addr,
            TEST_SERIAL,
            PrinterModel::H2C,
            Some(cert_sha256.clone()),
        )?;
        let ftps = BambuFtpsConfig::new(ftps_addr, TEST_SERIAL, Some(cert_sha256.clone()))?;
        let cam = BambuCameraConfig::new(
            cam_addr,
            TEST_SERIAL,
            PrinterModel::H2C,
            CameraProtocol::Rtsps322,
            Some(cert_sha256),
        )?;
        Ok(BambuLanBackend::new(mqtt, ftps, cam, test_credentials()?)?)
    }

    #[tokio::test]
    async fn mqtt_connect_waits_for_initial_push_status_before_ams_mapping_and_verifies_wire_payload()
    -> TestResult {
        let tls = generate_loopback_tls()?;
        let (port, mut published_rx, broker_task) = spawn_mock_mqtt_broker(
            tls.acceptor,
            MockMqttBehavior {
                initial_status_delay: Some(Duration::from_millis(80)),
                fail_project_file_ack: false,
            },
        )
        .await?;

        let backend = build_loopback_backend(port, tls.cert_sha256)?;
        backend.connect().await?;

        // Initial push_status MUST already be populated the instant connect() returns.
        let initial_telem = backend
            .telemetry_receiver()
            .borrow()
            .clone()
            .ok_or("expected initial telemetry immediately after connect()")?;
        assert_eq!(initial_telem.active_extruder, Some(1));
        assert_eq!(initial_telem.ams_units.len(), 1);

        // Immediately sending StartProjectFile with ams_mapping MUST succeed without racing empty state.
        let mapping = AmsMapping::from_slot_refs(vec![AmsSlotRef {
            ams_id: 0,
            slot_id: 0,
        }])?;
        backend
            .send_command(PrinterCommand::StartProjectFile(ProjectFileRequest {
                file: "benchy.gcode.3mf".to_owned(),
                plate_index: 1,
                use_ams: true,
                ams_mapping: Some(mapping),
                bed_leveling: true,
                flow_calibration: false,
                vibration_calibration: false,
                layer_inspect: false,
                timelapse: false,
            }))
            .await?;

        // First published message is pushall; second is project_file.
        let first = timeout(Duration::from_secs(3), published_rx.recv())
            .await?
            .ok_or("missing pushall packet")?;
        assert_eq!(first["pushing"]["command"], json!("pushall"));

        let second = timeout(Duration::from_secs(3), published_rx.recv())
            .await?
            .ok_or("missing project_file packet")?;
        assert_eq!(second["print"]["command"], json!("project_file"));
        assert_eq!(second["print"]["file"], json!("benchy.gcode.3mf"));
        assert_eq!(second["print"]["url"], json!("ftp:///benchy.gcode.3mf"));
        assert_eq!(second["print"]["bed_levelling"], json!(true));
        assert!(second["print"].get("bed_leveling").is_none());
        assert_eq!(second["print"]["profile_id"], json!("0"));
        assert_eq!(second["print"]["project_id"], json!("0"));
        assert_eq!(second["print"]["subtask_id"], json!("0"));
        assert_eq!(second["print"]["task_id"], json!("0"));
        assert_eq!(second["print"]["md5"], json!(""));

        backend.disconnect().await?;
        broker_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn mqtt_failed_command_ack_is_surfaced_on_backend_error_receiver() -> TestResult {
        let tls = generate_loopback_tls()?;
        let (port, mut published_rx, broker_task) = spawn_mock_mqtt_broker(
            tls.acceptor,
            MockMqttBehavior {
                initial_status_delay: Some(Duration::from_millis(10)),
                fail_project_file_ack: true,
            },
        )
        .await?;

        let backend = build_loopback_backend(port, tls.cert_sha256)?;
        backend.connect().await?;
        let _pushall = timeout(Duration::from_secs(3), published_rx.recv()).await?;

        let mut error_rx = backend.error_receiver();
        backend
            .send_command(PrinterCommand::StartProjectFile(ProjectFileRequest {
                file: "missing.gcode.3mf".to_owned(),
                plate_index: 1,
                use_ams: false,
                ams_mapping: None,
                bed_leveling: false,
                flow_calibration: false,
                vibration_calibration: false,
                layer_inspect: false,
                timelapse: false,
            }))
            .await?;

        timeout(Duration::from_secs(3), error_rx.changed()).await??;
        let observed_err = error_rx
            .borrow()
            .clone()
            .ok_or("expected CommandFailed on backend.error_receiver()")?;
        assert_eq!(
            observed_err,
            MqttSessionError::CommandFailed {
                command: Some("project_file".to_owned()),
                sequence_id: Some("2".to_owned()),
                result: "FAILED".to_owned(),
                reason: Some("file not found".to_owned()),
            }
        );

        // Subsequent SUCCESS ACK must not overwrite or emit another error event.
        backend.send_command(PrinterCommand::Pause).await?;
        let _pf = timeout(Duration::from_secs(3), published_rx.recv()).await?;
        let _pause = timeout(Duration::from_secs(3), published_rx.recv()).await?;
        let no_extra = timeout(Duration::from_millis(150), error_rx.changed()).await;
        assert!(no_extra.is_err(), "SUCCESS ACK must not emit session error");

        backend.disconnect().await?;
        broker_task.abort();
        Ok(())
    }

    #[tokio::test]
    async fn mqtt_connect_fails_closed_when_initial_push_status_times_out() -> TestResult {
        let tls = generate_loopback_tls()?;
        let (port, _published_rx, broker_task) = spawn_mock_mqtt_broker(
            tls.acceptor,
            MockMqttBehavior {
                initial_status_delay: None, // Never send push_status
                fail_project_file_ack: false,
            },
        )
        .await?;

        let guard = LanGuard::allow_loopback_for_tests();
        let addr = guard.parse_socket_addr(&format!("127.0.0.1:{port}"))?;
        let mut cfg = BambuMqttConfig::new(
            addr,
            TEST_SERIAL,
            PrinterModel::H2C,
            Some(tls.cert_sha256),
        )?;
        cfg.initial_status_timeout_ms = 200;
        let client = BambuMqttClient::new(cfg, test_credentials()?)?;

        let connect_err = client
            .connect()
            .await
            .err()
            .ok_or("expected connect() to time out when initial push_status never arrives")?;
        match connect_err {
            PrintError::ProtocolError(msg) => {
                assert!(
                    msg.contains("initial push_status"),
                    "unexpected timeout error message: {msg}"
                );
            }
            other => return Err(format!("expected ProtocolError timeout, got {other:?}").into()),
        }

        // Failed connect() must tear down its session atomically (no leaked active session).
        let send_err = client
            .send_command(PrinterCommand::Pause)
            .await
            .err()
            .ok_or("expected send_command to fail after failed connect()")?;
        assert!(matches!(send_err, PrintError::ProtocolError(_)));

        broker_task.abort();
        Ok(())
    }

    fn hex_lower(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(char::from(DIGITS[usize::from(b >> 4)]));
            out.push(char::from(DIGITS[usize::from(b & 0x0F)]));
        }
        out
    }
}
