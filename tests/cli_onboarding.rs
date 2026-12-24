// SPDX-License-Identifier: Apache-2.0

//! Tier 2 integration tests for `owo-printd` onboarding, config round-trip, permissions,
//! `${OWO_HOME}` expansion, real `--doctor` checks, and startup wiring.

use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use owo_printd::core::config::{
    FleetConfig, PrinterBackendKind, PrinterProfile, check_printer_credentials,
    onboard_printer_profile,
};
use owo_printd::core::credentials::{AccessCode, CredentialStore, InMemoryCredentialStore};
use owo_printd::core::{LanGuard, PrintError, PrinterId, PrinterModel};
use owo_printd::daemon::{read_json_frame, write_json_frame};
use owo_printd::models::ModelLibrary;
use owo_printd::slicer::{EMBEDDED_H2C_MACHINE_PRESET, seed_h2c_presets};
use serde_json::{Value, json};
use tokio::net::{UnixListener, UnixStream};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        // Keep Unix socket paths under macOS SUN_LEN (104 bytes) by rooting under /tmp.
        let dir = PathBuf::from(format!("/tmp/opd-{label}-{}-{seq}", std::process::id()));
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

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    async fn stop_gracefully(mut self) -> Result<std::process::ExitStatus, Box<dyn std::error::Error>> {
        let mut child = self.0.take().ok_or("child already stopped")?;
        let child_pid = i32::try_from(child.id())?;
        // SAFETY: sending SIGTERM to our own spawned child process PID.
        let rc = unsafe { libc::kill(child_pid, libc::SIGTERM) };
        assert_eq!(rc, 0);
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
        Ok(status)
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn create_fake_slicer_bin(dir: &Path) -> Result<PathBuf, Box<dyn std::error::Error>> {
    let bin = dir.join("mock-OrcaSlicer");
    fs::write(&bin, "#!/bin/sh\necho 'OrcaSlicer 2.3.0-mock'\n")?;
    fs::set_permissions(&bin, Permissions::from_mode(0o700))?;
    Ok(bin)
}

async fn complete_handshake(server: &mut UnixStream) -> Result<Value, Box<dyn std::error::Error>> {
    let hello = read_json_frame(server).await?.ok_or("missing hello")?;
    write_json_frame(
        server,
        &json!({ "type": "res", "id": hello["id"], "ok": true, "result": {} }),
    )
    .await?;

    let reg = read_json_frame(server)
        .await?
        .ok_or("missing service.register")?;
    write_json_frame(
        server,
        &json!({ "type": "res", "id": reg["id"], "ok": true, "result": {} }),
    )
    .await?;

    read_json_frame(server)
        .await?
        .ok_or_else(|| "missing initial state.publish".into())
}

#[test]
fn tier2_onboarding_writes_0700_dirs_0600_config_without_secrets_and_verifies_mock_keychain()
-> Result<(), Box<dyn std::error::Error>> {
    let owo_home = TempDirGuard::new("onboard")?;
    let print_dir = owo_home.path().join("products/print");
    let config_path = print_dir.join("config.toml");

    let store = InMemoryCredentialStore::new();
    let access_code = AccessCode::parse("A1B2C3D4")?;
    let tofu_pin = "deadbeef".repeat(8);

    let profile = PrinterProfile {
        id: PrinterId::parse("h2c-studio")?,
        name: "Studio H2C".to_owned(),
        serial: "01P00A450100001".to_owned(),
        model: PrinterModel::H2C,
        backend: PrinterBackendKind::BambuLan,
        lan_ip: LanGuard::strict().parse_ip("192.168.1.42")?,
        mqtt_port: 8883,
        ftps_port: 990,
        camera_port: None,
        tls_cert_sha256: Some(tofu_pin.clone()),
        keychain_account: Some("studio.h2c".to_owned()),
        vortek_hotends: Some(6),
        ams_units: Some(2),
        machine_profile: None,
    };

    let saved = onboard_printer_profile(&config_path, profile, &access_code, true, &store)?;
    assert_eq!(saved.printers.len(), 1);
    assert_eq!(
        saved.default_printer.as_ref().map(PrinterId::as_str),
        Some("h2c-studio")
    );

    let dir_mode = fs::symlink_metadata(&print_dir)?.permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700, "print config dir must be 0700");

    let file_mode = fs::symlink_metadata(&config_path)?.permissions().mode() & 0o777;
    assert_eq!(file_mode, 0o600, "config.toml must be 0600");

    let raw_toml = fs::read_to_string(&config_path)?;
    assert!(!raw_toml.contains("A1B2C3D4"));
    assert!(!raw_toml.contains("access_code"));
    assert!(raw_toml.contains(&tofu_pin));

    let reloaded = FleetConfig::load_from_file(&config_path)?;
    assert_eq!(reloaded, saved);
    assert_eq!(reloaded.printers[0].tls_cert_sha256, Some(tofu_pin));
    assert_eq!(
        reloaded.printers[0].keychain_account.as_deref(),
        Some("studio.h2c")
    );

    // Failed save_to_file (invalid vortek_hotends) must preserve existing config.toml intact.
    let mut bad_cfg = saved.clone();
    bad_cfg.printers[0].vortek_hotends = Some(99);
    assert!(matches!(
        bad_cfg.save_to_file(&config_path),
        Err(PrintError::ConfigError(_))
    ));
    assert_eq!(FleetConfig::load_from_file(&config_path)?, saved);

    // Verify mock Keychain check succeeds and detects deletion.
    let checks = check_printer_credentials(&reloaded, &store);
    assert_eq!(checks.len(), 1);
    assert!(checks[0].present);
    assert_eq!(checks[0].account_key, "studio.h2c");
    assert!(checks[0].error.is_none());

    store.delete_access_code("studio.h2c")?;
    let missing_checks = check_printer_credentials(&reloaded, &store);
    assert!(!missing_checks[0].present);

    Ok(())
}

#[test]
fn tier2_doctor_cli_checks_socket_models_presets_slicer_custom_profiles_and_fails_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let owo_home = TempDirGuard::new("doctor")?;
    let run_dir = owo_home.path().join("global/run");
    fs::create_dir_all(&run_dir)?;
    fs::set_permissions(&run_dir, Permissions::from_mode(0o700))?;
    let sock_path = run_dir.join("owod.sock");
    let _listener = std::os::unix::net::UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, Permissions::from_mode(0o600))?;

    let models_dir = owo_home.path().join("products/print/models");
    let profiles_dir = owo_home.path().join("products/print/profiles/h2c");
    let _models = ModelLibrary::open(models_dir.clone())?;
    let _presets = seed_h2c_presets(&profiles_dir)?;
    let fake_slicer = create_fake_slicer_bin(owo_home.path())?;

    let bin = env!("CARGO_BIN_EXE_owo-printd");

    // 1. Healthy fresh install with literal `${OWO_HOME}` in `--socket`.
    let output = Command::new(bin)
        .args([
            "--socket",
            "${OWO_HOME}/global/run/owod.sock",
            "--doctor",
            "--json",
        ])
        .env("OWO_HOME", owo_home.path())
        .env("OWO_PRINT_SLICER_BIN", &fake_slicer)
        .output()?;
    assert!(
        output.status.success(),
        "doctor should succeed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout)?;
    assert_eq!(report["ok"], json!(true));
    assert_eq!(report["socket_path"], json!(sock_path.display().to_string()));
    let checks = report["checks"].as_array().ok_or("missing checks array")?;
    let status_of = |id: &str| -> Option<&str> {
        checks
            .iter()
            .find(|c| c["id"] == json!(id))
            .and_then(|c| c["status"].as_str())
    };
    assert_eq!(status_of("owod_socket"), Some("pass"));
    assert_eq!(status_of("config"), Some("warn"));
    assert_eq!(status_of("slicer"), Some("pass"));
    assert_eq!(status_of("models_dir"), Some("pass"));
    assert_eq!(status_of("h2c_presets"), Some("pass"));

    // 2. Custom [slicer].profiles_dir with a valid user preset must pass --doctor.
    let custom_profiles = owo_home.path().join("custom-presets");
    fs::create_dir_all(&custom_profiles)?;
    fs::write(
        custom_profiles.join("my-h2c.json"),
        EMBEDDED_H2C_MACHINE_PRESET,
    )?;
    let custom_cfg_path = owo_home.path().join("custom.toml");
    fs::write(
        &custom_cfg_path,
        format!(
            "schema_version = 1\n[slicer]\nprofiles_dir = \"{}\"\n",
            custom_profiles.display()
        ),
    )?;
    let custom_out = Command::new(bin)
        .args([
            "--socket",
            "${OWO_HOME}/global/run/owod.sock",
            "--config",
            custom_cfg_path.to_str().ok_or("non-utf8 path")?,
            "--doctor",
            "--json",
        ])
        .env("OWO_HOME", owo_home.path())
        .env("OWO_PRINT_SLICER_BIN", &fake_slicer)
        .output()?;
    assert!(
        custom_out.status.success(),
        "doctor should accept valid custom profiles_dir: {}",
        String::from_utf8_lossy(&custom_out.stdout)
    );

    // 3. --json without --doctor must fail closed.
    let json_only = Command::new(bin)
        .arg("--json")
        .env("OWO_HOME", owo_home.path())
        .output()?;
    assert!(!json_only.status.success());

    // 4. Looser models_dir permissions (0755) must cause --doctor to fail closed.
    fs::set_permissions(&models_dir, Permissions::from_mode(0o755))?;
    let bad_perms = Command::new(bin)
        .args([
            "--socket",
            "${OWO_HOME}/global/run/owod.sock",
            "--doctor",
            "--json",
        ])
        .env("OWO_HOME", owo_home.path())
        .env("OWO_PRINT_SLICER_BIN", &fake_slicer)
        .output()?;
    assert!(!bad_perms.status.success());
    let bad_perms_report: Value = serde_json::from_slice(&bad_perms.stdout)?;
    assert_eq!(bad_perms_report["ok"], json!(false));
    fs::set_permissions(&models_dir, Permissions::from_mode(0o700))?;

    // 5. Corrupt config.toml containing an access_code secret must fail closed without leaking it.
    let config_path = owo_home.path().join("products/print/config.toml");
    fs::write(
        &config_path,
        "schema_version = 1\n[printers.h2c]\nlan_ip = \"192.168.1.50\"\nserial = \"01P00A450100001\"\nmodel = \"bambu-h2c\"\nbackend = \"bambu-lan\"\naccess_code = \"SECRET99\"\n",
    )?;
    let bad_cfg = Command::new(bin)
        .args([
            "--socket",
            "${OWO_HOME}/global/run/owod.sock",
            "--doctor",
            "--json",
        ])
        .env("OWO_HOME", owo_home.path())
        .env("OWO_PRINT_SLICER_BIN", &fake_slicer)
        .output()?;
    assert!(!bad_cfg.status.success());
    assert!(!String::from_utf8_lossy(&bad_cfg.stdout).contains("SECRET99"));
    assert!(!String::from_utf8_lossy(&bad_cfg.stderr).contains("SECRET99"));

    // 6. Missing owod.sock must cause --doctor to fail closed.
    let missing_sock = Command::new(bin)
        .args([
            "--socket",
            "${OWO_HOME}/global/run/missing.sock",
            "--doctor",
            "--json",
        ])
        .env("OWO_HOME", owo_home.path())
        .env("OWO_PRINT_SLICER_BIN", &fake_slicer)
        .output()?;
    assert!(!missing_sock.status.success());

    // 7. Insecure 0644 owod.sock must cause --doctor to fail closed (consistent with daemon).
    fs::set_permissions(&sock_path, Permissions::from_mode(0o644))?;
    let bad_sock_mode = Command::new(bin)
        .args([
            "--socket",
            "${OWO_HOME}/global/run/owod.sock",
            "--doctor",
            "--json",
        ])
        .env("OWO_HOME", owo_home.path())
        .env("OWO_PRINT_SLICER_BIN", &fake_slicer)
        .output()?;
    assert!(!bad_sock_mode.status.success());
    let bad_sock_report: Value = serde_json::from_slice(&bad_sock_mode.stdout)?;
    assert_eq!(bad_sock_report["ok"], json!(false));
    fs::set_permissions(&sock_path, Permissions::from_mode(0o600))?;

    Ok(())
}

#[test]
fn tier2_onboard_cli_rejects_cli_secret_and_non_lan_ips_fail_closed()
-> Result<(), Box<dyn std::error::Error>> {
    let owo_home = TempDirGuard::new("onboard-deny")?;
    let bin = env!("CARGO_BIN_EXE_owo-printd");

    let argv_secret = Command::new(bin)
        .args([
            "onboard",
            "--id",
            "h2c",
            "--ip",
            "192.168.1.50",
            "--serial",
            "01P00A450100001",
            "--access-code",
            "12345678",
        ])
        .env("OWO_HOME", owo_home.path())
        .output()?;
    assert!(!argv_secret.status.success());
    assert!(String::from_utf8_lossy(&argv_secret.stderr).contains("process lists"));

    for bad_ip in ["8.8.8.8", "127.0.0.1", "printer.local"] {
        let out = Command::new(bin)
            .args([
                "onboard",
                "--id",
                "h2c",
                "--ip",
                bad_ip,
                "--serial",
                "01P00A450100001",
                "--access-code-stdin",
            ])
            .env("OWO_HOME", owo_home.path())
            .stdin(Stdio::null())
            .output()?;
        assert!(
            !out.status.success(),
            "onboard must reject non-LAN IP '{bad_ip}'"
        );
    }

    Ok(())
}

#[tokio::test]
async fn tier2_daemon_startup_expands_owo_home_seeds_h2c_presets_and_runs_with_zero_printers()
-> Result<(), Box<dyn std::error::Error>> {
    let owo_home = TempDirGuard::new("fresh")?;
    let run_dir = owo_home.path().join("global/run");
    fs::create_dir_all(&run_dir)?;
    fs::set_permissions(&run_dir, Permissions::from_mode(0o700))?;
    let sock_path = run_dir.join("owod.sock");
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, Permissions::from_mode(0o600))?;
    let fake_slicer = create_fake_slicer_bin(owo_home.path())?;

    let bin = env!("CARGO_BIN_EXE_owo-printd");
    let child = ChildGuard::new(
        Command::new(bin)
            .args(["--socket", "${OWO_HOME}/global/run/owod.sock"])
            .env("OWO_HOME", owo_home.path())
            .env("OWO_PRINT_SLICER_BIN", &fake_slicer)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );

    let (mut server, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    let _state_pub = complete_handshake(&mut server).await?;

    write_json_frame(
        &mut server,
        &json!({
            "type": "req",
            "id": 10,
            "method": "service.call",
            "params": {
                "service_id": "print",
                "action": "print.list_profiles",
                "arguments": {}
            }
        }),
    )
    .await?;
    let profiles_resp = read_json_frame(&mut server)
        .await?
        .ok_or("missing list_profiles response")?;
    assert_eq!(profiles_resp["ok"], json!(true));
    let profiles = profiles_resp["result"]["profiles"]
        .as_array()
        .ok_or("missing profiles array")?;
    assert!(
        profiles
            .iter()
            .any(|p| p.as_str().is_some_and(|s| s.contains("owo-h2c-0.4.json")))
    );
    assert!(
        profiles
            .iter()
            .any(|p| p.as_str().is_some_and(|s| s.contains("owo-pla-h2c.json")))
    );

    write_json_frame(
        &mut server,
        &json!({
            "type": "req",
            "id": 12,
            "method": "service.call",
            "params": {
                "service_id": "print",
                "action": "print.list_printers",
                "arguments": {}
            }
        }),
    )
    .await?;
    let printers_resp = read_json_frame(&mut server)
        .await?
        .ok_or("missing list_printers response")?;
    assert_eq!(printers_resp["ok"], json!(true));
    assert_eq!(printers_resp["result"]["printers"], json!([]));

    let print_dir_mode = fs::symlink_metadata(owo_home.path().join("products/print"))?
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(print_dir_mode, 0o700);

    let status = child.stop_gracefully().await?;
    assert!(status.success(), "expected clean SIGTERM exit, got {status}");
    Ok(())
}

#[tokio::test]
async fn tier2_daemon_startup_loads_configured_printers_nonblocking_and_preserves_custom_config_parent_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let owo_home = TempDirGuard::new("cfg")?;
    let run_dir = owo_home.path().join("global/run");
    fs::create_dir_all(&run_dir)?;
    fs::set_permissions(&run_dir, Permissions::from_mode(0o700))?;
    let sock_path = run_dir.join("owod.sock");
    let listener = UnixListener::bind(&sock_path)?;
    fs::set_permissions(&sock_path, Permissions::from_mode(0o600))?;
    let fake_slicer = create_fake_slicer_bin(owo_home.path())?;

    // Place config in a shared 0755 dir to verify --config startup never chmods arbitrary parents.
    let shared_dir = owo_home.path().join("shared");
    fs::create_dir_all(&shared_dir)?;
    fs::set_permissions(&shared_dir, Permissions::from_mode(0o755))?;
    let config_path = shared_dir.join("custom.toml");

    let store = InMemoryCredentialStore::new();
    let code = AccessCode::parse("12345678")?;
    let p_alpha = PrinterProfile {
        id: PrinterId::parse("a-spare")?,
        name: "Spare Printer".to_owned(),
        serial: "01P00A450100002".to_owned(),
        model: PrinterModel::P1S,
        backend: PrinterBackendKind::BambuLan,
        lan_ip: LanGuard::strict().parse_ip("10.255.255.2")?,
        mqtt_port: 8883,
        ftps_port: 990,
        camera_port: None,
        tls_cert_sha256: None,
        keychain_account: None,
        vortek_hotends: None,
        ams_units: None,
        machine_profile: None,
    };
    let p_main = PrinterProfile {
        id: PrinterId::parse("h2c-main")?,
        name: "Main H2C".to_owned(),
        serial: "01P00A450100001".to_owned(),
        model: PrinterModel::H2C,
        backend: PrinterBackendKind::BambuLan,
        lan_ip: LanGuard::strict().parse_ip("10.255.255.1")?,
        mqtt_port: 8883,
        ftps_port: 990,
        camera_port: None,
        tls_cert_sha256: None,
        keychain_account: Some("main.h2c".to_owned()),
        vortek_hotends: None,
        ams_units: None,
        machine_profile: None,
    };
    let _ = onboard_printer_profile(&config_path, p_alpha, &code, false, &store)?;
    let _ = onboard_printer_profile(&config_path, p_main, &code, true, &store)?;

    let bin = env!("CARGO_BIN_EXE_owo-printd");
    let child = ChildGuard::new(
        Command::new(bin)
            .args([
                "--socket",
                "${OWO_HOME}/global/run/owod.sock",
                "--config",
                config_path.to_str().ok_or("non-utf8 path")?,
            ])
            .env("OWO_HOME", owo_home.path())
            .env("OWO_PRINT_SLICER_BIN", &fake_slicer)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?,
    );

    let (mut server, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    let state_pub = complete_handshake(&mut server).await?;
    assert_eq!(state_pub["params"]["payload"]["device_id"], json!("h2c-main"));
    assert_eq!(state_pub["params"]["payload"]["state"], json!("offline"));

    write_json_frame(
        &mut server,
        &json!({
            "type": "req",
            "id": 10,
            "method": "service.call",
            "params": {
                "service_id": "print",
                "action": "print.list_printers",
                "arguments": {}
            }
        }),
    )
    .await?;
    let printers_resp = read_json_frame(&mut server)
        .await?
        .ok_or("missing list_printers response")?;
    assert_eq!(printers_resp["ok"], json!(true));
    assert_eq!(
        printers_resp["result"]["printers"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );

    // Custom --config parent dir permissions must remain untouched (0755).
    let shared_mode = fs::symlink_metadata(&shared_dir)?.permissions().mode() & 0o777;
    assert_eq!(shared_mode, 0o755);

    let status = child.stop_gracefully().await?;
    assert!(status.success(), "expected clean SIGTERM exit, got {status}");
    Ok(())
}
