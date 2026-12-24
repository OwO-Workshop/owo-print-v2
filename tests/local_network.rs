// SPDX-License-Identifier: Apache-2.0

//! Tests for OwO Print.app packaging, unified Apple Dev/Prod DR signing/verification,
//! `owo-component.json` manifest invariants, macOS Sequoia Local Network consent preflight,
//! `EHOSTUNREACH` translation, and `auth.perm_report` reporting.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use owo_printd::bambu::MqttSessionError;
use owo_printd::core::{
    DNS_SERVICE_ERR_POLICY_DENIED, LOCAL_NETWORK_PERMISSION_ID, LOCAL_NETWORK_SETTINGS_PATH,
    LOCAL_NETWORK_SETTINGS_URL, LanGuard, LocalNetworkStatus, MAX_PREFLIGHT_TIMEOUT,
    NwConnectionState, NwErrorDomain, PRINT_BUNDLE_ID, PermReportDelivery, PrintError,
    build_auth_perm_report_params, build_auth_perm_report_service_call, clamp_preflight_timeout,
    classify_nw_transition, is_local_network_denied_errno, is_local_network_denied_io,
    local_network_denied_message_for_io, preflight_local_network,
    report_local_network_permission_best_effort, translate_lan_io_error, translate_print_error,
};
use owo_printd::daemon::{read_json_frame, write_json_frame};
use owo_printd::service::ServiceError;
use serde_json::{Value, json};
use tokio::net::UnixListener;

static LN_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, io::Error> {
        let seq = LN_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!("/tmp/opln-{label}-{}-{seq}", std::process::id()));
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

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn component_manifest_declares_app_bundle_and_associated_bundle_id_without_personal_paths()
-> Result<(), Box<dyn std::error::Error>> {
    let manifest_path = repo_root().join("owo-component.json");
    let raw = fs::read_to_string(&manifest_path)?;

    // ADR-0002 path hygiene (assembled dynamically so test source stays clean).
    for forbidden in [
        format!("{}{}", "/", "Users/"),
        format!("{}{}", "/", "Volumes/"),
        format!("{}{}", "/", "opt/homebrew"),
    ] {
        assert!(
            !raw.contains(&forbidden),
            "owo-component.json must not contain machine path token '{forbidden}'"
        );
    }

    let manifest: Value = serde_json::from_str(&raw)?;
    assert_eq!(manifest["schema_version"], json!(2));
    assert_eq!(manifest["service_id"], json!("print"));
    assert_eq!(manifest["bundle_name"], json!("OwO Print.app"));
    assert_eq!(manifest["executable_rel"], json!("Contents/MacOS/owo-printd"));
    assert_eq!(manifest["launch"]["bundle_name"], json!("OwO Print.app"));
    assert_eq!(
        manifest["launch"]["executable_rel"],
        json!("Contents/MacOS/owo-printd")
    );
    assert_eq!(
        manifest["launch"]["bin_rel"],
        json!("Contents/MacOS/owo-printd")
    );
    assert_eq!(manifest["launch"]["label"], json!(PRINT_BUNDLE_ID));
    assert_eq!(
        manifest["launch"]["associated_bundle_identifiers"],
        json!([PRINT_BUNDLE_ID])
    );
    assert_eq!(
        manifest["doctor"]["bin_rel"],
        json!("Contents/MacOS/owo-printd")
    );
    Ok(())
}

#[test]
fn packaging_info_plist_declares_lsuielement_and_local_network_usage_description()
-> Result<(), Box<dyn std::error::Error>> {
    let plist_path = repo_root().join("packaging/Info.plist");
    let raw = fs::read_to_string(&plist_path)?;
    assert!(raw.contains("<key>CFBundleIdentifier</key>"));
    assert!(raw.contains("<string>dev.owo.printd</string>"));
    assert!(raw.contains("<key>CFBundleExecutable</key>"));
    assert!(raw.contains("<string>owo-printd</string>"));
    assert!(raw.contains("<key>CFBundleName</key>"));
    assert!(raw.contains("<string>OwO Print</string>"));
    assert!(raw.contains("<key>LSUIElement</key>"));
    assert!(raw.contains("<true/>"));
    assert!(raw.contains("<key>NSLocalNetworkUsageDescription</key>"));
    assert!(raw.contains("RFC 1918"));

    #[cfg(target_os = "macos")]
    {
        let status = Command::new("plutil")
            .args(["-lint"])
            .arg(&plist_path)
            .status()?;
        assert!(status.success(), "plutil -lint failed on packaging/Info.plist");
    }

    Ok(())
}

#[test]
fn package_app_script_has_zero_personal_paths_and_passes_check_mode()
-> Result<(), Box<dyn std::error::Error>> {
    let script_path = repo_root().join("scripts/package-app.sh");
    let raw = fs::read_to_string(&script_path)?;
    for forbidden in [
        format!("{}{}", "/", "Users/"),
        format!("{}{}", "/", "Volumes/"),
        format!("{}{}", "/", "opt/homebrew"),
    ] {
        assert!(
            !raw.contains(&forbidden),
            "scripts/package-app.sh must not contain machine path token '{forbidden}'"
        );
    }

    let output = Command::new("bash")
        .arg(&script_path)
        .arg("--check")
        .output()?;
    assert!(
        output.status.success(),
        "package-app.sh --check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("id=dev.owo.printd"));

    // Explicit missing `--codesign-script` must fail closed instead of silently falling back.
    let missing_helper = Command::new("bash")
        .arg(&script_path)
        .args(["--check", "--codesign-script", "/nonexistent/codesign-owo.sh"])
        .output()?;
    assert!(
        !missing_helper.status.success(),
        "missing --codesign-script must fail closed"
    );

    // Regression test: extract_dr_ou_unique accepts both digit-leading quoted and letter-leading
    // unquoted Team IDs emitted by macOS `codesign -d -r-`, and rejects unterminated quotes.
    let dr_probe = Command::new("bash")
        .args([
            "-c",
            r#"
            set -euo pipefail
            script_path="$1"
            eval "$(sed -n '/^extract_dr_ou_unique()/,/^}/p' "$script_path")"
            got_quoted="$(extract_dr_ou_unique 'designated => identifier "dev.owo.printd" and certificate leaf[subject.OU] = "8LQ6QL6WKH"')"
            [ "$got_quoted" = "8LQ6QL6WKH" ]
            got_unquoted="$(extract_dr_ou_unique 'designated => identifier "dev.owo.printd" and certificate leaf[subject.OU] = ABCD123456 and anchor apple generic')"
            [ "$got_unquoted" = "ABCD123456" ]
            got_unterm="$(extract_dr_ou_unique 'designated => identifier "unterminated and certificate leaf[subject.OU] = ABCD123456')"
            [ -z "$got_unterm" ]
            "#,
            "bash",
        ])
        .arg(&script_path)
        .output()?;
    assert!(
        dr_probe.status.success(),
        "DR subject.OU parser regression check failed: stdout={} stderr={}",
        String::from_utf8_lossy(&dr_probe.stdout),
        String::from_utf8_lossy(&dr_probe.stderr)
    );

    #[cfg(target_os = "macos")]
    {
        // Regression test: `--check --dry-run-sign` copies `/usr/bin/true` without failing on SIP chflags.
        let dry_run = Command::new("bash")
            .arg(&script_path)
            .args(["--check", "--dry-run-sign", "--allow-adhoc", "--identity", "-"])
            .output()?;
        assert!(
            dry_run.status.success(),
            "package-app.sh --check --dry-run-sign failed: stdout={} stderr={}",
            String::from_utf8_lossy(&dry_run.stdout),
            String::from_utf8_lossy(&dry_run.stderr)
        );
        assert!(String::from_utf8_lossy(&dry_run.stdout).contains("--options runtime"));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
#[test]
fn package_app_signs_verifies_strict_deep_v_and_detects_tampering()
-> Result<(), Box<dyn std::error::Error>> {
    let script_path = repo_root().join("scripts/package-app.sh");
    let bin_path = PathBuf::from(env!("CARGO_BIN_EXE_owo-printd"));
    let out_dir = TempDirGuard::new("pkg-sign")?;

    // Build and sign using ad-hoc `--allow-adhoc --identity -` so this test stays deterministic
    // even on cert-less CI runners while still exercising real codesign + --verify --deep --strict -v.
    let output = Command::new("bash")
        .arg(&script_path)
        .args(["--out"])
        .arg(out_dir.path())
        .args(["--binary"])
        .arg(&bin_path)
        .args(["--sign", "--allow-adhoc", "--identity", "-"])
        .output()?;
    assert!(
        output.status.success(),
        "package-app.sh ad-hoc sign failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let app_dir = out_dir.path().join("OwO Print.app");
    assert!(app_dir.join("Contents/MacOS/owo-printd").is_file());
    assert!(app_dir.join("Contents/Info.plist").is_file());
    assert!(app_dir.join("Contents/Resources/owo-component.json").is_file());

    let verify = Command::new("codesign")
        .args(["--verify", "--deep", "--strict", "-v", "--"])
        .arg(&app_dir)
        .output()?;
    assert!(
        verify.status.success(),
        "codesign --verify --deep --strict -v failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );

    // Refusing ad-hoc without `--allow-adhoc` must fail closed.
    let deny_adhoc = Command::new("bash")
        .arg(&script_path)
        .args(["--out"])
        .arg(out_dir.path())
        .args(["--binary"])
        .arg(&bin_path)
        .args(["--sign", "--identity", "-"])
        .output()?;
    assert!(
        !deny_adhoc.status.success(),
        "ad-hoc '-' without --allow-adhoc must fail closed"
    );

    // Re-sign clean and verify tampering with bundled Info.plist breaks strict verification.
    let clean = Command::new("bash")
        .arg(&script_path)
        .args(["--out"])
        .arg(out_dir.path())
        .args(["--binary"])
        .arg(&bin_path)
        .args(["--sign", "--allow-adhoc", "--identity", "-"])
        .output()?;
    assert!(clean.status.success());

    let plist_in_bundle = app_dir.join("Contents/Info.plist");
    let mut tampered = fs::read_to_string(&plist_in_bundle)?;
    tampered.push_str("\n<!-- tampered -->\n");
    fs::write(&plist_in_bundle, tampered)?;

    let tampered_verify = Command::new("codesign")
        .args(["--verify", "--deep", "--strict", "-v", "--"])
        .arg(&app_dir)
        .output()?;
    assert!(
        !tampered_verify.status.success(),
        "tampered bundle must fail codesign --verify --deep --strict -v"
    );

    Ok(())
}

#[test]
fn translates_ehostunreach_enetunreach_eperm_and_preserves_other_errors() {
    for errno in [libc::EHOSTUNREACH, libc::ENETUNREACH, libc::EPERM, libc::EACCES] {
        assert!(is_local_network_denied_errno(errno));
        let io_err = io::Error::from_raw_os_error(errno);
        assert!(is_local_network_denied_io(&io_err));

        let translated = translate_lan_io_error(io_err, "192.168.1.50:8883");
        match translated {
            PrintError::LocalNetworkDenied(msg) => {
                assert!(msg.contains("192.168.1.50:8883"), "missing target: {msg}");
                assert!(
                    msg.contains(LOCAL_NETWORK_SETTINGS_PATH),
                    "missing Settings path: {msg}"
                );
                assert!(
                    msg.contains(LOCAL_NETWORK_SETTINGS_URL),
                    "missing deep link: {msg}"
                );
                assert!(msg.contains(PRINT_BUNDLE_ID), "missing bundle id: {msg}");
            }
            other => {
                assert!(
                    matches!(other, PrintError::LocalNetworkDenied(_)),
                    "expected LocalNetworkDenied for errno {errno}, got {other:?}"
                );
            }
        }
    }

    // ECONNREFUSED means the packet reached the LAN peer (not blocked by Sequoia privacy).
    assert!(!is_local_network_denied_errno(libc::ECONNREFUSED));
    let conn_refused = io::Error::from_raw_os_error(libc::ECONNREFUSED);
    assert!(!is_local_network_denied_io(&conn_refused));
    let preserved = translate_print_error(PrintError::Io(conn_refused), "192.168.1.50:8883");
    assert!(matches!(preserved, PrintError::Io(_)));

    let protocol = translate_print_error(
        PrintError::ProtocolError("handshake timeout".to_owned()),
        "192.168.1.50:8883",
    );
    assert!(matches!(protocol, PrintError::ProtocolError(_)));

    let mqtt_denied = MqttSessionError::LocalNetworkDenied(
        "LAN connection to 192.168.1.50:8883 was blocked".to_owned(),
    );
    assert!(matches!(
        mqtt_denied.to_print_error(),
        PrintError::LocalNetworkDenied(_)
    ));

    let svc_err = ServiceError::from_print_error(mqtt_denied.to_print_error());
    assert_eq!(svc_err.code(), "POLICY_DENIED");
    assert!(
        local_network_denied_message_for_io(
            &io::Error::from_raw_os_error(libc::EHOSTUNREACH),
            "192.168.1.50:8883"
        )
        .is_some_and(|m| m.contains(LOCAL_NETWORK_SETTINGS_URL))
    );
    assert!(
        local_network_denied_message_for_io(
            &io::Error::from_raw_os_error(libc::ECONNREFUSED),
            "192.168.1.50:8883"
        )
        .is_none()
    );
}

#[test]
fn nw_connection_transition_classifier_handles_granted_denied_and_pending() {
    assert_eq!(
        classify_nw_transition(NwConnectionState::Ready, None),
        Some(LocalNetworkStatus::Granted)
    );
    assert_eq!(
        classify_nw_transition(
            NwConnectionState::Failed,
            Some((NwErrorDomain::Posix, libc::ECONNREFUSED))
        ),
        Some(LocalNetworkStatus::Granted)
    );
    assert_eq!(
        classify_nw_transition(
            NwConnectionState::Waiting,
            Some((NwErrorDomain::Posix, libc::ECONNREFUSED))
        ),
        Some(LocalNetworkStatus::Granted)
    );
    assert_eq!(
        classify_nw_transition(
            NwConnectionState::Waiting,
            Some((NwErrorDomain::Posix, libc::EHOSTUNREACH))
        ),
        Some(LocalNetworkStatus::Denied)
    );
    assert_eq!(
        classify_nw_transition(
            NwConnectionState::Waiting,
            Some((NwErrorDomain::Dns, DNS_SERVICE_ERR_POLICY_DENIED))
        ),
        Some(LocalNetworkStatus::Denied)
    );
    assert_eq!(
        classify_nw_transition(
            NwConnectionState::Failed,
            Some((NwErrorDomain::Posix, libc::EPERM))
        ),
        Some(LocalNetworkStatus::Denied)
    );
    assert_eq!(
        classify_nw_transition(NwConnectionState::Preparing, None),
        None
    );
    assert_eq!(
        classify_nw_transition(NwConnectionState::Cancelled, None),
        None
    );

    assert_eq!(
        clamp_preflight_timeout(Duration::from_secs(60)),
        MAX_PREFLIGHT_TIMEOUT
    );
    assert_eq!(
        clamp_preflight_timeout(Duration::ZERO),
        Duration::from_millis(1)
    );
}

#[tokio::test]
async fn real_preflight_stays_strictly_bounded_for_unreachable_lan_target()
-> Result<(), Box<dyn std::error::Error>> {
    let addr = LanGuard::strict().socket_addr(LanGuard::strict().parse_ip("10.255.255.1")?, 8883)?;
    let started = Instant::now();
    let report = preflight_local_network(addr, Duration::from_millis(250)).await;
    let wall = started.elapsed();

    assert_eq!(report.target, "10.255.255.1:8883");
    assert!(
        wall <= Duration::from_secs(2),
        "preflight must remain strictly bounded; took {wall:?}"
    );
    assert!(matches!(
        report.status,
        LocalNetworkStatus::Granted
            | LocalNetworkStatus::Denied
            | LocalNetworkStatus::NotDetermined
            | LocalNetworkStatus::Unknown
    ));
    Ok(())
}

#[test]
fn auth_perm_report_payload_matches_owo_authd_deny_unknown_fields_schema() {
    let params = build_auth_perm_report_params(LocalNetworkStatus::Denied);
    let obj = params.as_object();
    assert_eq!(obj.map(serde_json::Map::len), Some(4));
    assert_eq!(params["host_id"], json!("local"));
    assert_eq!(params["bundle_id"], json!(PRINT_BUNDLE_ID));
    assert_eq!(params["permission"], json!(LOCAL_NETWORK_PERMISSION_ID));
    assert_eq!(params["status"], json!("denied"));

    let call = build_auth_perm_report_service_call(3, LocalNetworkStatus::Granted);
    assert_eq!(call["type"], json!("req"));
    assert_eq!(call["id"], json!(3));
    assert_eq!(call["method"], json!("service.call"));
    assert_eq!(call["params"]["service_id"], json!("auth"));
    assert_eq!(call["params"]["action"], json!("perm_report"));
    assert_eq!(call["params"]["arguments"]["status"], json!("granted"));
}

#[tokio::test]
async fn report_local_network_permission_delivers_over_owod_and_tolerates_offline_or_unsupported()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDirGuard::new("perm-report")?;
    let missing_sock = dir.path().join("missing.sock");

    // 1. Offline socket returns SkippedOffline cleanly without erroring.
    let offline = report_local_network_permission_best_effort(
        &missing_sock,
        LocalNetworkStatus::Granted,
        Duration::from_millis(500),
    )
    .await;
    assert!(matches!(offline, PermReportDelivery::SkippedOffline(_)));

    // 2. Mock owod accepting hello + auth.perm_report returns Reported.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700))?;
    let ok_sock = dir.path().join("owod-ok.sock");
    let listener = UnixListener::bind(&ok_sock)?;
    fs::set_permissions(&ok_sock, fs::Permissions::from_mode(0o600))?;
    let server = tokio::spawn(async move {
        let Ok((mut stream, _)) = listener.accept().await else {
            return Err::<Value, String>("accept failed".to_owned());
        };
        let hello = read_json_frame(&mut stream)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "missing hello".to_owned())?;
        if hello["params"]["role"] != json!("client") {
            return Err(format!(
                "expected owod PeerRole::Client ('client'), got {}",
                hello["params"]["role"]
            ));
        }
        if hello["params"]["protocol"] != json!("owo-ctl") {
            return Err(format!(
                "expected protocol 'owo-ctl', got {}",
                hello["params"]["protocol"]
            ));
        }
        write_json_frame(
            &mut stream,
            &json!({ "type": "res", "id": hello["id"], "ok": true, "result": {} }),
        )
        .await
        .map_err(|e| e.to_string())?;

        let call = read_json_frame(&mut stream)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "missing service.call".to_owned())?;
        write_json_frame(
            &mut stream,
            &json!({
                "type": "res",
                "id": call["id"],
                "ok": true,
                "result": {
                    "host_id": "local",
                    "bundle_id": PRINT_BUNDLE_ID,
                    "reported_count": 1,
                    "items": [
                        {
                            "host_id": "local",
                            "bundle_id": PRINT_BUNDLE_ID,
                            "app_name": "OwO Print",
                            "id": LOCAL_NETWORK_PERMISSION_ID,
                            "permission": LOCAL_NETWORK_PERMISSION_ID,
                            "label": "Local Network",
                            "status": "denied",
                            "dr_stable": true,
                            "settings_url": LOCAL_NETWORK_SETTINGS_URL,
                            "updated_at_unix_ms": 1_766_500_000_000u64
                        }
                    ]
                }
            }),
        )
        .await
        .map_err(|e| e.to_string())?;
        Ok(call)
    });

    let delivered = report_local_network_permission_best_effort(
        &ok_sock,
        LocalNetworkStatus::Denied,
        Duration::from_secs(2),
    )
    .await;
    assert_eq!(delivered, PermReportDelivery::Reported);
    let captured_call = server.await??;
    assert_eq!(captured_call["method"], json!("service.call"));
    assert_eq!(captured_call["params"]["service_id"], json!("auth"));
    assert_eq!(captured_call["params"]["action"], json!("perm_report"));
    assert_eq!(
        captured_call["params"]["arguments"],
        json!({
            "host_id": "local",
            "bundle_id": "dev.owo.printd",
            "permission": "local_network",
            "status": "denied"
        })
    );

    // 3. Pre-#447 owod/auth returning ok: false is tolerated cleanly as UnsupportedOrRejected.
    let reject_sock = dir.path().join("owod-reject.sock");
    let reject_listener = UnixListener::bind(&reject_sock)?;
    fs::set_permissions(&reject_sock, fs::Permissions::from_mode(0o600))?;
    let reject_server = tokio::spawn(async move {
        if let Ok((mut stream, _)) = reject_listener.accept().await
            && let Ok(Some(hello)) = read_json_frame(&mut stream).await
        {
            let _ = write_json_frame(
                &mut stream,
                &json!({ "type": "res", "id": hello["id"], "ok": true, "result": {} }),
            )
            .await;
            if let Ok(Some(call)) = read_json_frame(&mut stream).await {
                let _ = write_json_frame(
                    &mut stream,
                    &json!({
                        "type": "res",
                        "id": call["id"],
                        "ok": false,
                        "error": { "code": "METHOD_NOT_FOUND", "message": "perm_report not supported" }
                    }),
                )
                .await;
            }
        }
    });

    let rejected = report_local_network_permission_best_effort(
        &reject_sock,
        LocalNetworkStatus::NotDetermined,
        Duration::from_secs(2),
    )
    .await;
    assert!(matches!(
        rejected,
        PermReportDelivery::UnsupportedOrRejected(_)
    ));
    let _ = reject_server.await;

    // 4. Insecure 0644 socket must be refused fail-closed before connecting.
    let bad_mode_sock = dir.path().join("owod-bad.sock");
    let _bad_listener = UnixListener::bind(&bad_mode_sock)?;
    fs::set_permissions(&bad_mode_sock, fs::Permissions::from_mode(0o644))?;
    let refused = report_local_network_permission_best_effort(
        &bad_mode_sock,
        LocalNetworkStatus::Granted,
        Duration::from_secs(1),
    )
    .await;
    assert!(matches!(refused, PermReportDelivery::SkippedOffline(_)));

    Ok(())
}
