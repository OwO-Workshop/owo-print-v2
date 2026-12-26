// SPDX-License-Identifier: Apache-2.0

//! `owo-printd` daemon entry point, onboarding CLI (`onboard`/`setup`), and real `--doctor`:
//! - Expands `${OWO_HOME}` in `--socket` and `--config`.
//! - Seeds `3DBenchy.stl` (`0700` models dir) and embedded H2C starter presets (`0700`/`0600`).
//! - Loads `~/.owo/products/print/config.toml` (starting cleanly with 0 printers if absent).
//! - Wires `MacOsKeychainStore`, `BambuLanBackend` (with non-blocking resilient reconnect),
//!   and auto-discovered `OrcaSlicer`/`BambuStudio` CLI into `PrintService`.
//! - Connects outbound-only to `owod.sock` over `AF_UNIX`.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use owo_printd::bambu::{
    BambuLanBackend, MqttSessionError, PinnedLanCertVerifier, build_lan_tls_config,
    parse_sha256_hex,
};
#[cfg(target_os = "macos")]
use owo_printd::core::MacOsKeychainStore;
use owo_printd::core::config::{
    FleetConfig, PrinterBackendKind, PrinterProfile, SlicerBackendKind, check_printer_credentials,
    default_config_path, ensure_private_dir, expand_owo_home, is_supported_schema_model,
    onboard_printer_profile,
};
use owo_printd::core::credentials::{
    AccessCode, CredentialStore, DEFAULT_KEYCHAIN_SERVICE, validate_keychain_account,
    validate_printer_serial,
};
#[cfg(not(target_os = "macos"))]
use owo_printd::core::InMemoryCredentialStore;
use owo_printd::core::{
    CameraFrameStream, DEFAULT_PREFLIGHT_TIMEOUT, LanGuard, LanSocketAddr, LocalNetworkStatus,
    PrintError, PrinterBackend, PrinterId, PrinterModel, preflight_local_network,
    preflight_local_network_blocking, report_local_network_permission_best_effort,
    translate_print_error,
};
use owo_printd::daemon::{
    CameraStreamProvider, connect_and_run_with_camera, default_peer_auth_policy,
    resolve_socket_path,
};
use owo_printd::models::{ModelLibrary, STARTER_BENCHY_FILENAME, default_models_dir};
use owo_printd::service::{PrintService, PrinterEntry};
use owo_printd::shm_camera::ShmCameraWriter;
use owo_printd::slicer::{
    CliSlicerBackend, SlicerError, SlicerKind, default_h2c_profiles_dir, discover_slicer,
    load_preset, seed_default_h2c_presets,
};
use rustls::pki_types::ServerName;
use serde::Serialize;
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use zeroize::Zeroize;

const DEFAULT_MQTT_PORT: u16 = 8883;
const DEFAULT_FTPS_PORT: u16 = 990;
const TOFU_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const PRINTER_CONNECT_INITIAL_BACKOFF: Duration = Duration::from_secs(1);
const PRINTER_CONNECT_MAX_BACKOFF: Duration = Duration::from_secs(30);
const PRINTER_DISCONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_STDIN_ACCESS_CODE_LINE_BYTES: u64 = 256;

const STARTER_H2C_PRESET_REL_PATHS: [&str; 3] = [
    "machine/owo-h2c-0.4.json",
    "process/owo-0.20mm-standard-h2c.json",
    "filament/owo-pla-h2c.json",
];

fn print_usage() {
    println!(
        "Usage:\n\
         \x20 owo-printd [--socket <path>] [--config <path>]\n\
         \x20 owo-printd --doctor [--socket <path>] [--config <path>] [--json]\n\
         \x20 owo-printd onboard --id <id> --ip <lan-ipv4> --serial <serial> [options]\n\
         \x20 owo-printd --version\n\
         \n\
         Connects outbound-only to owod.sock ($OWO_CTL_SOCK or ${{OWO_HOME}}/global/run/owod.sock).\n\
         \n\
         Onboarding options (subcommand: onboard | setup):\n\
         \x20 --id <id>                  Printer ID (^[a-z0-9][a-z0-9_-]{{0,31}}$)\n\
         \x20 --ip <lan-ipv4>            Strict RFC 1918 / link-local IPv4 literal\n\
         \x20 --serial <serial>          Printer device serial (4..=64 chars)\n\
         \x20 --model <model>            bambu-h2c (default), bambu-h2d, bambu-x1c, bambu-p1s, bambu-a1, custom\n\
         \x20 --label <name>             Human display label (optional, 1..=64 chars)\n\
         \x20 --keychain-account <acct>  Custom Keychain account alias (^[a-z0-9][a-z0-9._-]{{0,63}}$)\n\
         \x20 --mqtt-port <port>         LAN MQTT port (default: 8883)\n\
         \x20 --ftps-port <port>         LAN FTPS port (default: 990)\n\
         \x20 --camera-port <port>       LAN camera port (optional)\n\
         \x20 --tls-cert-sha256 <hex>    Pinned 64-hex SHA-256 TLS certificate fingerprint\n\
         \x20 --probe-tls                Connect once to <ip>:<mqtt-port> to capture TOFU TLS pin\n\
         \x20 --access-code-stdin        Read LAN Access Code from stdin\n\
         \x20 --access-code-env <VAR>    Read LAN Access Code from environment variable <VAR>\n\
         \x20 --default                  Set this printer as default_printer\n\
         \x20 --config <path>            Config path override (default: ${{OWO_HOME}}/products/print/config.toml)"
    );
}

fn default_credential_store() -> Arc<dyn CredentialStore> {
    #[cfg(target_os = "macos")]
    {
        Arc::new(MacOsKeychainStore::new())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Arc::new(InMemoryCredentialStore::new())
    }
}

fn resolve_effective_socket(cli_socket: Option<&Path>) -> Result<PathBuf, String> {
    match cli_socket {
        Some(p) => {
            let expanded = expand_owo_home(p);
            resolve_socket_path(Some(&expanded))
        }
        None => resolve_socket_path(None),
    }
    .map_err(|err| format!("cannot resolve owod socket path: {err}"))
}

fn resolve_effective_config(cli_config: Option<&Path>) -> Result<PathBuf, String> {
    if let Some(p) = cli_config {
        return Ok(expand_owo_home(p));
    }
    default_config_path().ok_or_else(|| {
        "cannot resolve config path: neither OWO_HOME nor HOME is set".to_owned()
    })
}

fn slicer_kind_from_config(kind: SlicerBackendKind) -> SlicerKind {
    match kind {
        SlicerBackendKind::Auto => SlicerKind::Auto,
        SlicerBackendKind::OrcaSlicer => SlicerKind::OrcaSlicer,
        SlicerBackendKind::BambuStudio => SlicerKind::BambuStudio,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum DoctorStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DoctorCheck {
    id: &'static str,
    status: DoctorStatus,
    detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct DoctorReport {
    version: String,
    socket_path: String,
    config_path: String,
    ok: bool,
    checks: Vec<DoctorCheck>,
}

fn check_owod_socket(socket_path: &Path) -> DoctorCheck {
    let policy = match default_peer_auth_policy() {
        Ok(p) => p,
        Err(err) => {
            return DoctorCheck {
                id: "owod_socket",
                status: DoctorStatus::Fail,
                detail: format!("peer-auth policy error for {}: {err}", socket_path.display()),
            };
        }
    };
    match owo_ctl::transport::connect_verified_with_policy(
        socket_path,
        Duration::from_secs(2),
        &policy,
    ) {
        Ok((_stream, _peer)) => DoctorCheck {
            id: "owod_socket",
            status: DoctorStatus::Pass,
            detail: format!("verified connection to {}", socket_path.display()),
        },
        Err(err) => DoctorCheck {
            id: "owod_socket",
            status: DoctorStatus::Fail,
            detail: format!("unable to verify {}: {err}", socket_path.display()),
        },
    }
}

fn validate_doctor_dir<'a>(
    label: &str,
    dir: Option<&'a Path>,
    require_0700: bool,
) -> Result<&'a Path, String> {
    let Some(root) = dir else {
        return Err(format!(
            "cannot resolve {label}: neither OWO_HOME nor HOME is set"
        ));
    };
    let meta = fs::symlink_metadata(root)
        .map_err(|err| format!("{label} {} unavailable: {err}", root.display()))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(format!(
            "{label} {} must be a regular non-symlink directory",
            root.display()
        ));
    }
    if require_0700 {
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o700 {
            return Err(format!(
                "{label} {} has mode {:04o}; expected 0700",
                root.display(),
                mode
            ));
        }
    }
    Ok(root)
}

fn check_models_dir(models_dir: Option<&Path>) -> DoctorCheck {
    let root = match validate_doctor_dir("models dir", models_dir, true) {
        Ok(r) => r,
        Err(detail) => {
            return DoctorCheck {
                id: "models_dir",
                status: DoctorStatus::Fail,
                detail,
            };
        }
    };
    let benchy = root.join(STARTER_BENCHY_FILENAME);
    match fs::symlink_metadata(&benchy) {
        Ok(bm) if !bm.file_type().is_symlink() && bm.is_file() => DoctorCheck {
            id: "models_dir",
            status: DoctorStatus::Pass,
            detail: format!(
                "{} (mode 0700, {} present)",
                root.display(),
                STARTER_BENCHY_FILENAME
            ),
        },
        Ok(_) => DoctorCheck {
            id: "models_dir",
            status: DoctorStatus::Fail,
            detail: format!("{} must be a regular non-symlink file", benchy.display()),
        },
        Err(err) => DoctorCheck {
            id: "models_dir",
            status: DoctorStatus::Fail,
            detail: format!("starter model {} missing: {err}", benchy.display()),
        },
    }
}

fn collect_preset_json_files(dir: &Path, depth: u8, out: &mut Vec<PathBuf>) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() && depth == 0 {
            collect_preset_json_files(&path, 1, out)?;
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            out.push(path);
        }
    }
    Ok(())
}

fn check_h2c_presets(
    custom_profiles_dir: Option<&Path>,
    default_profiles_dir: Option<&Path>,
) -> DoctorCheck {
    let is_custom = custom_profiles_dir.is_some();
    let root = match validate_doctor_dir(
        "profiles dir",
        custom_profiles_dir.or(default_profiles_dir),
        !is_custom,
    ) {
        Ok(r) => r,
        Err(detail) => {
            return DoctorCheck {
                id: "h2c_presets",
                status: DoctorStatus::Fail,
                detail,
            };
        }
    };
    if is_custom {
        let mut presets = Vec::new();
        if let Err(err) = collect_preset_json_files(root, 0, &mut presets) {
            return DoctorCheck {
                id: "h2c_presets",
                status: DoctorStatus::Fail,
                detail: format!("failed to scan custom profiles dir {}: {err}", root.display()),
            };
        }
        presets.sort();
        if presets.is_empty() {
            return DoctorCheck {
                id: "h2c_presets",
                status: DoctorStatus::Fail,
                detail: format!("no .json presets found in custom profiles dir {}", root.display()),
            };
        }
        for preset_path in &presets {
            if let Err(err) = load_preset(preset_path) {
                return DoctorCheck {
                    id: "h2c_presets",
                    status: DoctorStatus::Fail,
                    detail: format!("preset {} invalid: {err}", preset_path.display()),
                };
            }
        }
        return DoctorCheck {
            id: "h2c_presets",
            status: DoctorStatus::Pass,
            detail: format!(
                "{} custom preset(s) validated in {}",
                presets.len(),
                root.display()
            ),
        };
    }

    for rel in STARTER_H2C_PRESET_REL_PATHS {
        let preset_path = root.join(rel);
        if let Err(err) = load_preset(&preset_path) {
            return DoctorCheck {
                id: "h2c_presets",
                status: DoctorStatus::Fail,
                detail: format!("preset {} invalid or missing: {err}", preset_path.display()),
            };
        }
    }
    DoctorCheck {
        id: "h2c_presets",
        status: DoctorStatus::Pass,
        detail: format!("3 starter H2C presets validated in {}", root.display()),
    }
}

fn check_local_network(
    loaded_config: Option<&FleetConfig>,
    config_failed: bool,
    run_live_probe: bool,
) -> (DoctorCheck, Option<LocalNetworkStatus>) {
    if config_failed {
        return (
            DoctorCheck {
                id: "local_network",
                status: DoctorStatus::Warn,
                detail: "skipped because config.toml failed validation".to_owned(),
            },
            None,
        );
    }
    let Some(first_printer) =
        loaded_config.and_then(|cfg| ordered_printers(cfg).into_iter().next())
    else {
        return (
            DoctorCheck {
                id: "local_network",
                status: DoctorStatus::Warn,
                detail: "no printers configured; skipping macOS Local Network preflight".to_owned(),
            },
            None,
        );
    };
    if !run_live_probe {
        return (
            DoctorCheck {
                id: "local_network",
                status: DoctorStatus::Warn,
                detail: format!(
                    "live Local Network preflight skipped for {}:{}",
                    first_printer.lan_ip, first_printer.mqtt_port
                ),
            },
            None,
        );
    }
    let addr = match LanGuard::strict().socket_addr(first_printer.lan_ip, first_printer.mqtt_port) {
        Ok(a) => a,
        Err(err) => {
            return (
                DoctorCheck {
                    id: "local_network",
                    status: DoctorStatus::Fail,
                    detail: format!("invalid printer LAN socket address: {err}"),
                },
                None,
            );
        }
    };
    let preflight = preflight_local_network_blocking(addr, DEFAULT_PREFLIGHT_TIMEOUT);
    let status = match preflight.status {
        LocalNetworkStatus::Granted => DoctorStatus::Pass,
        LocalNetworkStatus::Denied | LocalNetworkStatus::Restricted => DoctorStatus::Fail,
        LocalNetworkStatus::NotDetermined | LocalNetworkStatus::Unknown => DoctorStatus::Warn,
    };
    (
        DoctorCheck {
            id: "local_network",
            status,
            detail: format!(
                "{} (target={}, status={}, {}ms)",
                preflight.detail,
                preflight.target,
                preflight.status.as_str(),
                preflight.elapsed_ms
            ),
        },
        Some(preflight.status),
    )
}

fn build_doctor_report(
    socket_path: &Path,
    config_path: &Path,
    models_dir: Option<&Path>,
    default_profiles_dir: Option<&Path>,
    store: &dyn CredentialStore,
    run_live_local_network_probe: bool,
) -> (DoctorReport, Option<LocalNetworkStatus>) {
    let mut checks = Vec::with_capacity(7);

    checks.push(check_owod_socket(socket_path));

    let loaded_config: Option<FleetConfig> = match FleetConfig::load_from_file(config_path) {
        Ok(cfg) => {
            checks.push(DoctorCheck {
                id: "config",
                status: DoctorStatus::Pass,
                detail: format!(
                    "valid {} ({} printer(s) configured)",
                    config_path.display(),
                    cfg.printers.len()
                ),
            });
            Some(cfg)
        }
        Err(PrintError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
            checks.push(DoctorCheck {
                id: "config",
                status: DoctorStatus::Warn,
                detail: format!(
                    "no config at {}; run 'owo-printd onboard' to add a printer",
                    config_path.display()
                ),
            });
            None
        }
        Err(err) => {
            checks.push(DoctorCheck {
                id: "config",
                status: DoctorStatus::Fail,
                detail: format!("invalid {}: {err}", config_path.display()),
            });
            None
        }
    };

    let config_failed = checks
        .iter()
        .any(|c| c.id == "config" && c.status == DoctorStatus::Fail);

    match loaded_config.as_ref() {
        Some(cfg) if !cfg.printers.is_empty() => {
            let results = check_printer_credentials(cfg, store);
            let missing_or_err: Vec<String> = results
                .iter()
                .filter(|r| !r.present || r.error.is_some())
                .map(|r| match &r.error {
                    Some(e) => format!("{} (account='{}', error={e})", r.printer_id, r.account_key),
                    None => format!("{} (account='{}', missing)", r.printer_id, r.account_key),
                })
                .collect();
            if missing_or_err.is_empty() {
                checks.push(DoctorCheck {
                    id: "keychain",
                    status: DoctorStatus::Pass,
                    detail: format!(
                        "{} printer credential(s) present in Keychain service '{}'",
                        results.len(),
                        DEFAULT_KEYCHAIN_SERVICE
                    ),
                });
            } else {
                checks.push(DoctorCheck {
                    id: "keychain",
                    status: DoctorStatus::Fail,
                    detail: format!(
                        "missing or unreadable Keychain access code(s): {}",
                        missing_or_err.join(", ")
                    ),
                });
            }
        }
        Some(_) => {
            checks.push(DoctorCheck {
                id: "keychain",
                status: DoctorStatus::Warn,
                detail: "no printers configured; run 'owo-printd onboard'".to_owned(),
            });
        }
        None if config_failed => {
            checks.push(DoctorCheck {
                id: "keychain",
                status: DoctorStatus::Warn,
                detail: "skipped because config.toml failed validation".to_owned(),
            });
        }
        None => {
            checks.push(DoctorCheck {
                id: "keychain",
                status: DoctorStatus::Warn,
                detail: "no printers configured; skipping Keychain check".to_owned(),
            });
        }
    }

    let (slicer_kind, explicit_slicer_path, custom_profiles_dir) =
        if let Some(ref cfg) = loaded_config {
            (
                slicer_kind_from_config(cfg.slicer.backend),
                cfg.slicer
                    .binary_path
                    .as_deref()
                    .map(|p| expand_owo_home(Path::new(p))),
                cfg.slicer
                    .profiles_dir
                    .as_deref()
                    .map(|p| expand_owo_home(Path::new(p))),
            )
        } else {
            (SlicerKind::Auto, None, None)
        };

    match discover_slicer(slicer_kind, explicit_slicer_path.as_deref()) {
        Ok(binary) => checks.push(DoctorCheck {
            id: "slicer",
            status: DoctorStatus::Pass,
            detail: format!("{:?} at {}", binary.kind, binary.path.display()),
        }),
        Err(SlicerError::BinaryNotFound { .. }) if explicit_slicer_path.is_none() => {
            checks.push(DoctorCheck {
                id: "slicer",
                status: DoctorStatus::Warn,
                detail: "no slicer binary found (checked OrcaSlicer and BambuStudio); install one or set OWO_PRINT_SLICER_BIN".to_owned(),
            });
        }
        Err(err) => checks.push(DoctorCheck {
            id: "slicer",
            status: DoctorStatus::Fail,
            detail: format!("slicer discovery failed: {err}"),
        }),
    }

    checks.push(check_models_dir(models_dir));
    checks.push(check_h2c_presets(
        custom_profiles_dir.as_deref(),
        default_profiles_dir,
    ));
    let (ln_check, observed_ln_status) = check_local_network(
        loaded_config.as_ref(),
        config_failed,
        run_live_local_network_probe,
    );
    checks.push(ln_check);

    let ok = !checks.iter().any(|c| c.status == DoctorStatus::Fail);
    (
        DoctorReport {
            version: env!("CARGO_PKG_VERSION").to_owned(),
            socket_path: socket_path.display().to_string(),
            config_path: config_path.display().to_string(),
            ok,
            checks,
        },
        observed_ln_status,
    )
}

fn print_doctor_report(report: &DoctorReport, as_json: bool) -> ExitCode {
    if as_json {
        match serde_json::to_string_pretty(report) {
            Ok(encoded) => println!("{encoded}"),
            Err(err) => {
                eprintln!("owo-printd: failed to serialize doctor report: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        let summary = if report.ok { "OK" } else { "FAIL" };
        println!("owo-printd {} doctor (status={summary})", report.version);
        println!("  socket={}", report.socket_path);
        println!("  config={}", report.config_path);
        for check in &report.checks {
            let tag = match check.status {
                DoctorStatus::Pass => "PASS",
                DoctorStatus::Warn => "WARN",
                DoctorStatus::Fail => "FAIL",
            };
            println!("  [{tag}] {}: {}", check.id, check.detail);
        }
    }
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AccessCodeSource {
    Prompt,
    Stdin,
    EnvVar(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OnboardOptions {
    id: String,
    ip: String,
    serial: String,
    model: String,
    label: Option<String>,
    keychain_account: Option<String>,
    mqtt_port: u16,
    ftps_port: u16,
    camera_port: Option<u16>,
    tls_cert_sha256: Option<String>,
    probe_tls: bool,
    access_code_source: AccessCodeSource,
    set_default: bool,
    config_path: Option<PathBuf>,
}

fn parse_u16_arg(flag: &str, raw: Option<String>) -> Result<u16, String> {
    let val = raw.ok_or_else(|| format!("owo-printd onboard: {flag} requires a port argument"))?;
    let port = val
        .parse::<u16>()
        .map_err(|_| format!("owo-printd onboard: invalid port for {flag}: '{val}'"))?;
    if port == 0 {
        return Err(format!("owo-printd onboard: {flag} must be 1..=65535"));
    }
    Ok(port)
}

fn parse_onboard_args<I: IntoIterator<Item = String>>(args: I) -> Result<OnboardOptions, String> {
    let mut id: Option<String> = None;
    let mut ip: Option<String> = None;
    let mut serial: Option<String> = None;
    let mut model = "bambu-h2c".to_owned();
    let mut label: Option<String> = None;
    let mut keychain_account: Option<String> = None;
    let mut mqtt_port: u16 = DEFAULT_MQTT_PORT;
    let mut ftps_port: u16 = DEFAULT_FTPS_PORT;
    let mut camera_port: Option<u16> = None;
    let mut tls_cert_sha256: Option<String> = None;
    let mut probe_tls = false;
    let mut access_code_source: Option<AccessCodeSource> = None;
    let mut set_default = false;
    let mut config_path: Option<PathBuf> = None;

    let mut iter = args.into_iter();
    let next_val = |iter: &mut <I as IntoIterator>::IntoIter, flag: &str| -> Result<String, String> {
        iter.next()
            .ok_or_else(|| format!("owo-printd onboard: {flag} requires a value"))
    };

    while let Some(arg) = iter.next() {
        if arg == "--access-code" || arg.starts_with("--access-code=") {
            return Err(
                "owo-printd onboard: refusing --access-code on command line (secrets leak in process lists); use --access-code-stdin, --access-code-env <VAR>, or interactive prompt"
                    .to_owned(),
            );
        }
        match arg.as_str() {
            "--id" => id = Some(next_val(&mut iter, "--id")?),
            "--ip" => ip = Some(next_val(&mut iter, "--ip")?),
            "--serial" => serial = Some(next_val(&mut iter, "--serial")?),
            "--model" => model = next_val(&mut iter, "--model")?,
            "--label" => label = Some(next_val(&mut iter, "--label")?),
            "--keychain-account" => {
                keychain_account = Some(next_val(&mut iter, "--keychain-account")?);
            }
            "--mqtt-port" => mqtt_port = parse_u16_arg("--mqtt-port", iter.next())?,
            "--ftps-port" => ftps_port = parse_u16_arg("--ftps-port", iter.next())?,
            "--camera-port" => camera_port = Some(parse_u16_arg("--camera-port", iter.next())?),
            "--tls-cert-sha256" => {
                tls_cert_sha256 = Some(next_val(&mut iter, "--tls-cert-sha256")?);
            }
            "--probe-tls" => probe_tls = true,
            "--access-code-stdin" => {
                if access_code_source.is_some() {
                    return Err(
                        "owo-printd onboard: specify at most one of --access-code-stdin or --access-code-env"
                            .to_owned(),
                    );
                }
                access_code_source = Some(AccessCodeSource::Stdin);
            }
            "--access-code-env" => {
                if access_code_source.is_some() {
                    return Err(
                        "owo-printd onboard: specify at most one of --access-code-stdin or --access-code-env"
                            .to_owned(),
                    );
                }
                let var = next_val(&mut iter, "--access-code-env")?;
                if var.is_empty() {
                    return Err(
                        "owo-printd onboard: --access-code-env variable name must not be empty"
                            .to_owned(),
                    );
                }
                access_code_source = Some(AccessCodeSource::EnvVar(var));
            }
            "--default" => set_default = true,
            "--config" => config_path = Some(PathBuf::from(next_val(&mut iter, "--config")?)),
            other => {
                return Err(format!("owo-printd onboard: unknown argument '{other}'"));
            }
        }
    }

    if probe_tls && tls_cert_sha256.is_some() {
        return Err(
            "owo-printd onboard: --probe-tls cannot be combined with --tls-cert-sha256".to_owned(),
        );
    }

    let id = id.ok_or_else(|| "owo-printd onboard: missing required --id <id>".to_owned())?;
    let ip = ip.ok_or_else(|| "owo-printd onboard: missing required --ip <lan-ipv4>".to_owned())?;
    let serial =
        serial.ok_or_else(|| "owo-printd onboard: missing required --serial <serial>".to_owned())?;

    Ok(OnboardOptions {
        id,
        ip,
        serial,
        model,
        label,
        keychain_account,
        mqtt_port,
        ftps_port,
        camera_port,
        tls_cert_sha256,
        probe_tls,
        access_code_source: access_code_source.unwrap_or(AccessCodeSource::Prompt),
        set_default,
        config_path,
    })
}

fn read_access_code_from_reader<R: BufRead>(reader: R) -> Result<AccessCode, PrintError> {
    let mut line = String::new();
    let mut capped = reader.take(MAX_STDIN_ACCESS_CODE_LINE_BYTES.saturating_add(1));
    if let Err(err) = capped.read_line(&mut line) {
        line.zeroize();
        return Err(PrintError::Io(err));
    }
    if u64::try_from(line.len()).is_ok_and(|n| n > MAX_STDIN_ACCESS_CODE_LINE_BYTES) {
        line.zeroize();
        return Err(PrintError::InvalidAccessCode(format!(
            "access code input exceeds maximum line length of {MAX_STDIN_ACCESS_CODE_LINE_BYTES} bytes"
        )));
    }
    while line.ends_with('\n') || line.ends_with('\r') {
        line.pop();
    }
    AccessCode::new(line)
}

struct TermiosEchoGuard {
    fd: libc::c_int,
    original: libc::termios,
}

impl Drop for TermiosEchoGuard {
    fn drop(&mut self) {
        // SAFETY: restoring previously fetched `termios` state for `self.fd`.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &raw const self.original);
        }
    }
}

fn read_access_code_interactive(printer_id: &str) -> Result<AccessCode, PrintError> {
    let stdin = io::stdin();
    let fd = libc::STDIN_FILENO;
    // SAFETY: `libc::isatty` is safe for any file descriptor.
    let is_tty = unsafe { libc::isatty(fd) == 1 };
    let _echo_guard = if is_tty {
        let mut stderr = io::stderr();
        let _ = write!(stderr, "Enter LAN Access Code for '{printer_id}': ");
        let _ = stderr.flush();
        // SAFETY: `tcgetattr`/`tcsetattr` operate on valid `termios` storage for TTY `STDIN_FILENO`.
        // Fail closed if disabling echo fails so the access code is never echoed to the terminal.
        let guard = unsafe {
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &raw mut orig) != 0 {
                return Err(PrintError::Io(io::Error::last_os_error()));
            }
            let mut no_echo = orig;
            no_echo.c_lflag &= !libc::ECHO;
            if libc::tcsetattr(fd, libc::TCSANOW, &raw const no_echo) != 0 {
                return Err(PrintError::Io(io::Error::last_os_error()));
            }
            TermiosEchoGuard { fd, original: orig }
        };
        Some(guard)
    } else {
        None
    };

    let res = read_access_code_from_reader(stdin.lock());
    if is_tty {
        eprintln!();
    }
    res
}

fn resolve_access_code(
    source: &AccessCodeSource,
    printer_id: &str,
) -> Result<AccessCode, PrintError> {
    match source {
        AccessCodeSource::Stdin => read_access_code_from_reader(io::stdin().lock()),
        AccessCodeSource::EnvVar(var) => {
            let mut raw = std::env::var(var).map_err(|_| {
                PrintError::InvalidAccessCode(format!(
                    "environment variable '{var}' is not set or not valid UTF-8"
                ))
            })?;
            while raw.ends_with('\n') || raw.ends_with('\r') {
                raw.pop();
            }
            AccessCode::new(raw)
        }
        AccessCodeSource::Prompt => read_access_code_interactive(printer_id),
    }
}

async fn probe_tofu_tls_fingerprint(
    addr: LanSocketAddr,
    timeout: Duration,
) -> Result<String, PrintError> {
    probe_tofu_tls_fingerprint_addr(addr.to_socket_addr(), timeout).await
}

async fn probe_tofu_tls_fingerprint_addr(
    addr: std::net::SocketAddr,
    timeout: Duration,
) -> Result<String, PrintError> {
    let verifier = Arc::new(PinnedLanCertVerifier::tofu());
    let tls_config = build_lan_tls_config(Arc::clone(&verifier))?;
    let connector = TlsConnector::from(tls_config);
    let server_name = ServerName::IpAddress(addr.ip().into());

    let handshake = async {
        let tcp = TcpStream::connect(addr).await?;
        let _tls = connector.connect(server_name, tcp).await?;
        Ok::<(), PrintError>(())
    };
    tokio::time::timeout(timeout, handshake)
        .await
        .map_err(|_| {
            PrintError::ProtocolError(format!(
                "TOFU TLS probe to {addr} timed out after {}s",
                timeout.as_secs()
            ))
        })??;

    verifier.captured_fingerprint_hex().ok_or_else(|| {
        PrintError::ProtocolError(format!(
            "TOFU TLS handshake with {addr} completed without capturing a certificate fingerprint"
        ))
    })
}

fn build_profile_from_onboard(
    opts: &OnboardOptions,
    resolved_tls_pin: Option<String>,
) -> Result<PrinterProfile, PrintError> {
    let id = PrinterId::parse(&opts.id)?;
    let lan_ip = LanGuard::strict().parse_ip(&opts.ip)?;
    validate_printer_serial(&opts.serial)?;
    if !is_supported_schema_model(&opts.model) {
        return Err(PrintError::ConfigError(format!(
            "unsupported model '{}'; expected one of bambu-h2c, bambu-h2d, bambu-x1c, bambu-p1s, bambu-a1, custom",
            opts.model
        )));
    }
    if let Some(ref label) = opts.label
        && (label.trim().is_empty() || label.chars().count() > 64)
    {
        return Err(PrintError::ConfigError(
            "label must be 1..=64 non-blank characters".to_owned(),
        ));
    }
    if let Some(ref acct) = opts.keychain_account {
        validate_keychain_account(acct)?;
    }
    let tls_cert_sha256 = match resolved_tls_pin {
        Some(raw) => {
            let _ = parse_sha256_hex(&raw)?;
            Some(raw.to_ascii_lowercase())
        }
        None => None,
    };

    Ok(PrinterProfile {
        name: opts.label.clone().unwrap_or_else(|| id.to_string()),
        id,
        serial: opts.serial.clone(),
        model: PrinterModel::parse(&opts.model),
        backend: PrinterBackendKind::BambuLan,
        lan_ip,
        mqtt_port: opts.mqtt_port,
        ftps_port: opts.ftps_port,
        camera_port: opts.camera_port,
        tls_cert_sha256,
        keychain_account: opts.keychain_account.clone(),
        vortek_hotends: None,
        ams_units: None,
        machine_profile: None,
    })
}

fn run_onboard_cli(raw_args: Vec<String>) -> ExitCode {
    if raw_args.iter().any(|a| a == "--help" || a == "-h") {
        print_usage();
        return ExitCode::SUCCESS;
    }
    let opts = match parse_onboard_args(raw_args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::FAILURE;
        }
    };
    let config_path = match resolve_effective_config(opts.config_path.as_deref()) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("owo-printd onboard: {msg}");
            return ExitCode::FAILURE;
        }
    };

    // Validate non-secret arguments before prompting for credentials or probing LAN.
    let mut profile = match build_profile_from_onboard(&opts, opts.tls_cert_sha256.clone()) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("owo-printd onboard: invalid printer configuration: {err}");
            return ExitCode::FAILURE;
        }
    };

    if opts.probe_tls {
        let addr = match LanGuard::strict().socket_addr(profile.lan_ip, profile.mqtt_port) {
            Ok(a) => a,
            Err(err) => {
                eprintln!("owo-printd onboard: invalid LAN address for TLS probe: {err}");
                return ExitCode::FAILURE;
            }
        };
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(err) => {
                eprintln!("owo-printd onboard: failed to start runtime for TLS probe: {err}");
                return ExitCode::FAILURE;
            }
        };
        let target_label = addr.to_socket_addr().to_string();
        let preflight = preflight_local_network_blocking(addr, DEFAULT_PREFLIGHT_TIMEOUT);
        let probe_res = if preflight.status == LocalNetworkStatus::Denied {
            Err(PrintError::LocalNetworkDenied(preflight.detail))
        } else {
            rt.block_on(probe_tofu_tls_fingerprint(addr, TOFU_PROBE_TIMEOUT))
                .map_err(|err| translate_print_error(err, &target_label))
        };
        match probe_res {
            Ok(fp) => profile.tls_cert_sha256 = Some(fp),
            Err(err) => {
                if matches!(err, PrintError::LocalNetworkDenied(_))
                    && let Ok(sock) = resolve_effective_socket(None)
                {
                    let _ = rt.block_on(report_local_network_permission_best_effort(
                        &sock,
                        LocalNetworkStatus::Denied,
                        Duration::from_secs(1),
                    ));
                }
                eprintln!("owo-printd onboard: TOFU TLS probe failed: {err}");
                return ExitCode::FAILURE;
            }
        }
    }

    let access_code = match resolve_access_code(&opts.access_code_source, profile.id.as_str()) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("owo-printd onboard: {err}");
            return ExitCode::FAILURE;
        }
    };

    let printer_id = profile.id.to_string();
    let schema_model = profile.schema_model_str();
    let lan_ip = profile.lan_ip;
    let credential_key = profile.credential_key().to_owned();
    let tls_pin = profile.tls_cert_sha256.clone();

    let store = default_credential_store();
    let saved = match onboard_printer_profile(
        &config_path,
        profile,
        &access_code,
        opts.set_default,
        store.as_ref(),
    ) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("owo-printd onboard: failed: {err}");
            return ExitCode::FAILURE;
        }
    };
    drop(access_code);

    // Seed local models dir (0700) and starter H2C presets (0700/0600) so --doctor passes right away.
    if let Err(err) = ModelLibrary::open_default() {
        eprintln!("owo-printd onboard: warning: failed to seed models dir: {err}");
    }
    if let Err(err) = seed_default_h2c_presets() {
        eprintln!("owo-printd onboard: warning: failed to seed H2C presets: {err}");
    }

    let pin_note = match tls_pin {
        Some(ref fp) => format!(" tls_cert_sha256={fp}"),
        None => String::new(),
    };
    println!(
        "Onboarded printer '{printer_id}' ({schema_model} @ {lan_ip}) -> {} (keychain='{credential_key}', service='{DEFAULT_KEYCHAIN_SERVICE}', printers={}){pin_note}",
        config_path.display(),
        saved.printers.len(),
    );
    ExitCode::SUCCESS
}

fn ordered_printers(config: &FleetConfig) -> Vec<&PrinterProfile> {
    let mut ordered = Vec::with_capacity(config.printers.len());
    if let Some(ref default_id) = config.default_printer
        && let Some(default_profile) = config.printers.iter().find(|p| &p.id == default_id)
    {
        ordered.push(default_profile);
    }
    for profile in &config.printers {
        if config.default_printer.as_ref() != Some(&profile.id) {
            ordered.push(profile);
        }
    }
    ordered
}

struct FleetCameraStreamProvider {
    backends: BTreeMap<String, Arc<BambuLanBackend>>,
    default_printer_id: Option<String>,
}

impl FleetCameraStreamProvider {
    fn new(
        backends: impl IntoIterator<Item = (String, Arc<BambuLanBackend>)>,
        default_printer_id: Option<String>,
    ) -> Self {
        let mut map = BTreeMap::new();
        let mut first_id: Option<String> = None;
        for (id, backend) in backends {
            if first_id.is_none() {
                first_id = Some(id.clone());
            }
            map.insert(id, backend);
        }
        let resolved_default = default_printer_id
            .filter(|id| map.contains_key(id))
            .or(first_id);
        Self {
            backends: map,
            default_printer_id: resolved_default,
        }
    }

    fn resolve_backend(
        &self,
        printer_id: Option<&str>,
    ) -> Result<(&str, &Arc<BambuLanBackend>), PrintError> {
        if let Some(requested) = printer_id.map(str::trim).filter(|id| !id.is_empty()) {
            return self
                .backends
                .get_key_value(requested)
                .map(|(id, backend)| (id.as_str(), backend))
                .ok_or_else(|| {
                    PrintError::ConfigError(format!("unknown printer_id '{requested}'"))
                });
        }
        self.default_printer_id
            .as_deref()
            .and_then(|id| self.backends.get_key_value(id))
            .or_else(|| self.backends.iter().next())
            .map(|(id, backend)| (id.as_str(), backend))
            .ok_or_else(|| PrintError::ConfigError("no printers configured".to_owned()))
    }
}

#[async_trait]
impl CameraStreamProvider for FleetCameraStreamProvider {
    async fn start_camera_stream(
        &self,
        printer_id: Option<&str>,
    ) -> Result<CameraFrameStream, PrintError> {
        let (_, backend) = self.resolve_backend(printer_id)?;
        backend.start_camera_stream().await
    }

    async fn start_camera_stream_to_shm(
        &self,
        printer_id: Option<&str>,
        writer: Arc<ShmCameraWriter>,
    ) -> Result<CameraFrameStream, PrintError> {
        let (_, backend) = self.resolve_backend(printer_id)?;
        backend.start_camera_stream_to_shm(writer).await
    }
}

async fn connect_printer_resilient(
    printer_id: String,
    target_addr: String,
    socket_path: PathBuf,
    backend: Arc<BambuLanBackend>,
) {
    // Retry initial connection until BambuMqttClient's internal event loop owns ongoing reconnects.
    let mut err_rx = backend.error_receiver();
    let mut telemetry_rx = backend.telemetry_receiver();
    let mut backoff = PRINTER_CONNECT_INITIAL_BACKOFF;
    let mut reported_denied = false;
    loop {
        match backend.connect().await {
            Ok(()) => {
                if reported_denied {
                    reported_denied = false;
                    let _ = report_local_network_permission_best_effort(
                        &socket_path,
                        LocalNetworkStatus::Granted,
                        Duration::from_secs(1),
                    )
                    .await;
                }
                break;
            }
            Err(err) => {
                let translated = translate_print_error(err, &target_addr);
                if matches!(translated, PrintError::LocalNetworkDenied(_)) && !reported_denied {
                    reported_denied = true;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let _ = report_local_network_permission_best_effort(
                        &socket_path,
                        LocalNetworkStatus::Denied,
                        Duration::from_secs(1),
                    )
                    .await;
                }
                eprintln!(
                    "owo-printd: printer '{printer_id}' offline ({translated}); retrying in {}s",
                    backoff.as_secs()
                );
                tokio::time::sleep(backoff).await;
                backoff = backoff.saturating_mul(2).min(PRINTER_CONNECT_MAX_BACKOFF);
            }
        }
    }

    // Monitor async session errors and post-denial recovery without competing with
    // BambuMqttClient's internal reconnect loop.
    loop {
        let session_err = err_rx.borrow_and_update().clone();
        if let Some(session_err) = session_err {
            eprintln!("owo-printd: printer '{printer_id}' session error: {session_err:?}");
            if matches!(session_err, MqttSessionError::LocalNetworkDenied(_)) && !reported_denied {
                reported_denied = true;
                let _ = report_local_network_permission_best_effort(
                    &socket_path,
                    LocalNetworkStatus::Denied,
                    Duration::from_secs(1),
                )
                .await;
            }
            if matches!(session_err, MqttSessionError::TlsPinMismatch { .. }) {
                return;
            }
        }
        tokio::select! {
            res = err_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
            res = telemetry_rx.changed(), if reported_denied => {
                if res.is_err() {
                    return;
                }
                if telemetry_rx.borrow_and_update().is_some() {
                    reported_denied = false;
                    let _ = report_local_network_permission_best_effort(
                        &socket_path,
                        LocalNetworkStatus::Granted,
                        Duration::from_secs(1),
                    )
                    .await;
                }
            }
        }
    }
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(first) = raw_args.first().map(String::as_str)
        && matches!(first, "onboard" | "setup")
    {
        return run_onboard_cli(raw_args.into_iter().skip(1).collect());
    }

    let mut cli_socket: Option<PathBuf> = None;
    let mut cli_config: Option<PathBuf> = None;
    let mut doctor = false;
    let mut doctor_json = false;
    let mut args = raw_args.into_iter();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--version" | "-V" => {
                println!("owo-printd {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--help" | "-h" => {
                print_usage();
                return ExitCode::SUCCESS;
            }
            "--doctor" => {
                doctor = true;
            }
            "--json" => {
                doctor_json = true;
            }
            "--socket" => {
                let Some(val) = args.next() else {
                    eprintln!("owo-printd: --socket requires a path argument");
                    return ExitCode::FAILURE;
                };
                cli_socket = Some(PathBuf::from(val));
            }
            "--config" => {
                let Some(val) = args.next() else {
                    eprintln!("owo-printd: --config requires a path argument");
                    return ExitCode::FAILURE;
                };
                cli_config = Some(PathBuf::from(val));
            }
            other => {
                eprintln!("owo-printd: unknown argument '{other}'");
                return ExitCode::FAILURE;
            }
        }
    }

    if doctor_json && !doctor {
        eprintln!("owo-printd: --json is only valid together with --doctor");
        return ExitCode::FAILURE;
    }

    let socket_path = match resolve_effective_socket(cli_socket.as_deref()) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("owo-printd: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let config_path = match resolve_effective_config(cli_config.as_deref()) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("owo-printd: {msg}");
            return ExitCode::FAILURE;
        }
    };

    if doctor {
        let store = default_credential_store();
        let models_dir = default_models_dir();
        let profiles_dir = default_h2c_profiles_dir();
        let (report, observed_ln_status) = build_doctor_report(
            &socket_path,
            &config_path,
            models_dir.as_deref(),
            profiles_dir.as_deref(),
            store.as_ref(),
            true,
        );
        let owod_up = report
            .checks
            .iter()
            .any(|c| c.id == "owod_socket" && c.status == DoctorStatus::Pass);
        if owod_up
            && let Some(ln_status) = observed_ln_status
            && let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
        {
            let _ = rt.block_on(report_local_network_permission_best_effort(
                &socket_path,
                ln_status,
                Duration::from_secs(1),
            ));
        }
        return print_doctor_report(&report, doctor_json);
    }

    // Only enforce 0700 on OwO's own print directory; never mutate arbitrary --config parents.
    if cli_config.is_none()
        && let Some(parent) = config_path.parent()
        && let Err(err) = ensure_private_dir(parent)
    {
        eprintln!(
            "owo-printd: failed to prepare print directory '{}': {err}",
            parent.display()
        );
        return ExitCode::FAILURE;
    }

    let models = match ModelLibrary::open_default() {
        Ok(lib) => lib,
        Err(err) => {
            eprintln!("owo-printd: failed to initialize model library: {err}");
            return ExitCode::FAILURE;
        }
    };

    let seeded_presets = match seed_default_h2c_presets() {
        Ok(presets) => presets,
        Err(err) => {
            eprintln!("owo-printd: failed to seed embedded H2C presets: {err}");
            return ExitCode::FAILURE;
        }
    };

    let config = match FleetConfig::load_from_file(&config_path) {
        Ok(cfg) => cfg,
        Err(PrintError::Io(err)) if err.kind() == io::ErrorKind::NotFound => {
            eprintln!(
                "owo-printd: no config.toml at {}; starting with 0 printers. Run 'owo-printd onboard --id h2c --ip <lan-ipv4> --serial <serial> --access-code-stdin' to configure a printer.",
                config_path.display()
            );
            FleetConfig::default()
        }
        Err(err) => {
            eprintln!(
                "owo-printd: failed to load {}: {err}",
                config_path.display()
            );
            return ExitCode::FAILURE;
        }
    };

    let mut service = PrintService::new(models);

    let effective_profiles_dir = config
        .slicer
        .profiles_dir
        .as_deref()
        .map(|p| expand_owo_home(Path::new(p)))
        .unwrap_or(seeded_presets.root);
    service.set_profiles_dir(effective_profiles_dir);

    let slicer_kind = slicer_kind_from_config(config.slicer.backend);
    let explicit_slicer = config
        .slicer
        .binary_path
        .as_deref()
        .map(|p| expand_owo_home(Path::new(p)));
    match discover_slicer(slicer_kind, explicit_slicer.as_deref()) {
        Ok(binary) => {
            let slicer = CliSlicerBackend::new(binary)
                .with_default_timeout(Duration::from_secs(config.slicer.timeout_secs));
            service.set_slicer(Arc::new(slicer));
        }
        Err(err) => {
            eprintln!("owo-printd: slicer unavailable ({err}); continuing without headless slicer");
        }
    }

    let credentials = default_credential_store();
    let mut configured_backends: Vec<(String, String, Arc<BambuLanBackend>)> =
        Vec::with_capacity(config.printers.len());
    let mut first_lan_target: Option<LanSocketAddr> = None;

    for profile in ordered_printers(&config) {
        if first_lan_target.is_none() {
            first_lan_target = LanGuard::strict()
                .socket_addr(profile.lan_ip, profile.mqtt_port)
                .ok();
        }
        let target_addr = format!("{}:{}", profile.lan_ip, profile.mqtt_port);
        match BambuLanBackend::from_profile(profile, Arc::clone(&credentials)) {
            Ok(backend) => {
                let backend = Arc::new(backend);
                service.register_printer(PrinterEntry {
                    id: profile.id.to_string(),
                    name: profile.name.clone(),
                    model: profile.model.as_str().to_owned(),
                    backend: Arc::clone(&backend) as Arc<dyn PrinterBackend>,
                });
                configured_backends.push((profile.id.to_string(), target_addr, backend));
            }
            Err(err) => {
                eprintln!(
                    "owo-printd: failed to initialize backend for printer '{}': {err}",
                    profile.id
                );
                return ExitCode::FAILURE;
            }
        }
    }

    let camera_provider: Arc<dyn CameraStreamProvider> = Arc::new(FleetCameraStreamProvider::new(
        configured_backends
            .iter()
            .map(|(id, _, backend)| (id.clone(), Arc::clone(backend))),
        config.default_printer.as_ref().map(ToString::to_string),
    ));

    let service = Arc::new(service);
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("owo-printd: failed to start async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };

    let exit_res = rt.block_on(async {
        // Coordinate bounded Sequoia Local Network preflight before spawning printer connect loops
        // inside one background task so `connect_and_run_with_camera` registers with `owod`
        // immediately while preventing startup `auth.perm_report` status races.
        let startup_backends = configured_backends.clone();
        let startup_sock = socket_path.clone();
        let startup_task = (!startup_backends.is_empty()).then(|| {
            tokio::spawn(async move {
                if let Some(addr) = first_lan_target {
                    let report = preflight_local_network(addr, DEFAULT_PREFLIGHT_TIMEOUT).await;
                    if report.status == LocalNetworkStatus::Denied {
                        eprintln!(
                            "owo-printd: {}",
                            PrintError::LocalNetworkDenied(report.detail.clone())
                        );
                    }
                    // Let the primary `connect_and_run_with_camera` owod session establish before
                    // opening an auxiliary `auth.perm_report` client connection.
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    let _ = report_local_network_permission_best_effort(
                        &startup_sock,
                        report.status,
                        Duration::from_secs(1),
                    )
                    .await;
                }

                let mut connect_tasks = JoinSet::new();
                for (id, target_addr, backend) in startup_backends {
                    connect_tasks.spawn(connect_printer_resilient(
                        id,
                        target_addr,
                        startup_sock.clone(),
                        backend,
                    ));
                }
                while connect_tasks.join_next().await.is_some() {}
            })
        });

        let daemon_res =
            connect_and_run_with_camera(&socket_path, service, Some(camera_provider)).await;

        if let Some(handle) = startup_task {
            handle.abort();
        }
        for (_, _, backend) in &configured_backends {
            let _ = tokio::time::timeout(PRINTER_DISCONNECT_TIMEOUT, backend.disconnect()).await;
        }

        daemon_res
    });

    // Never stall SIGTERM exit waiting for an aborted blocking NWConnection preflight thread.
    rt.shutdown_timeout(Duration::from_millis(250));

    match exit_res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("owo-printd: daemon exited with error: {err}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use owo_printd::core::InMemoryCredentialStore;
    use owo_printd::slicer::seed_h2c_presets;
    use std::os::unix::net::UnixListener as StdUnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};

    static BIN_TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(label: &str) -> Result<PathBuf, io::Error> {
        let seq = BIN_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!("/tmp/opdb-{label}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    #[test]
    fn onboard_args_reject_secret_on_command_line_and_conflicting_flags() {
        let err = parse_onboard_args(vec![
            "--id".to_owned(),
            "h2c".to_owned(),
            "--ip".to_owned(),
            "192.168.1.50".to_owned(),
            "--serial".to_owned(),
            "01P00A450100001".to_owned(),
            "--access-code".to_owned(),
            "12345678".to_owned(),
        ]);
        assert!(err.is_err());

        let conflict = parse_onboard_args(vec![
            "--id".to_owned(),
            "h2c".to_owned(),
            "--ip".to_owned(),
            "192.168.1.50".to_owned(),
            "--serial".to_owned(),
            "01P00A450100001".to_owned(),
            "--probe-tls".to_owned(),
            "--tls-cert-sha256".to_owned(),
            "a".repeat(64),
        ]);
        assert!(conflict.is_err());
    }

    #[test]
    fn onboard_and_doctor_with_in_memory_store_round_trip_without_leaking_secrets()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = temp_dir("doctor-roundtrip")?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        let sock_path = root.join("owod.sock");
        let _listener = StdUnixListener::bind(&sock_path)?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600))?;

        let config_path = root.join("products/print/config.toml");
        let models_dir = root.join("products/print/models");
        let profiles_dir = root.join("products/print/profiles/h2c");
        let _models = ModelLibrary::open(models_dir.clone())?;
        let _presets = seed_h2c_presets(&profiles_dir)?;

        let opts = parse_onboard_args(vec![
            "--id".to_owned(),
            "h2c-desk".to_owned(),
            "--ip".to_owned(),
            "192.168.1.77".to_owned(),
            "--serial".to_owned(),
            "01P00A450100001".to_owned(),
            "--keychain-account".to_owned(),
            "desk.h2c".to_owned(),
            "--tls-cert-sha256".to_owned(),
            "AB".repeat(32),
            "--access-code-stdin".to_owned(),
            "--default".to_owned(),
        ])?;

        let store = InMemoryCredentialStore::new();
        let secret = AccessCode::parse("98765432")?;
        let profile = build_profile_from_onboard(&opts, opts.tls_cert_sha256.clone())?;
        let cfg = onboard_printer_profile(&config_path, profile, &secret, opts.set_default, &store)?;
        assert_eq!(cfg.printers.len(), 1);
        assert_eq!(cfg.printers[0].tls_cert_sha256, Some("ab".repeat(32)));

        let (report, _) = build_doctor_report(
            &sock_path,
            &config_path,
            Some(&models_dir),
            Some(&profiles_dir),
            &store,
            false,
        );
        let serialized = serde_json::to_string(&report)?;
        assert!(!serialized.contains("98765432"));
        assert!(report.ok, "doctor report failed: {serialized}");
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "keychain" && c.status == DoctorStatus::Pass)
        );
        assert!(
            report
                .checks
                .iter()
                .any(|c| c.id == "local_network" && c.status == DoctorStatus::Warn)
        );

        // Removing the Keychain entry must flip doctor to FAIL.
        store.delete_access_code("desk.h2c")?;
        let (failing, _) = build_doctor_report(
            &sock_path,
            &config_path,
            Some(&models_dir),
            Some(&profiles_dir),
            &store,
            false,
        );
        assert!(!failing.ok);
        assert!(
            failing
                .checks
                .iter()
                .any(|c| c.id == "keychain" && c.status == DoctorStatus::Fail)
        );

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn read_access_code_from_reader_caps_oversized_input_and_rejects_blank_label() {
        let huge = format!("{}\n", "a".repeat(512));
        let err = read_access_code_from_reader(io::Cursor::new(huge.as_bytes()));
        assert!(matches!(err, Err(PrintError::InvalidAccessCode(_))));

        if let Ok(opts) = parse_onboard_args(vec![
            "--id".to_owned(),
            "h2c".to_owned(),
            "--ip".to_owned(),
            "192.168.1.50".to_owned(),
            "--serial".to_owned(),
            "01P00A450100001".to_owned(),
            "--label".to_owned(),
            "   ".to_owned(),
        ]) {
            assert!(build_profile_from_onboard(&opts, None).is_err());
        }
    }

    #[tokio::test]
    async fn probe_tofu_tls_fingerprint_captures_exact_leaf_sha256()
    -> Result<(), Box<dyn std::error::Error>> {
        use owo_printd::bambu::{lan_crypto_provider, sha256_hex};
        use rustls::ServerConfig;
        use rustls::pki_types::PrivateKeyDer;
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()])?;
        let cert_der = cert.cert.der().clone();
        let expected_fp = sha256_hex(cert_der.as_ref());
        let key_der = PrivateKeyDer::Pkcs8(cert.signing_key.serialize_der().into());

        let server_cfg = ServerConfig::builder_with_provider(lan_crypto_provider())
            .with_safe_default_protocol_versions()?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)?;
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let local_addr = listener.local_addr()?;
        let server_task = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await {
                let _ = acceptor.accept(stream).await;
            }
        });

        let captured = probe_tofu_tls_fingerprint_addr(local_addr, Duration::from_secs(3)).await?;
        assert_eq!(captured, expected_fp);

        let _ = server_task.await;
        Ok(())
    }

    #[tokio::test]
    async fn fleet_camera_stream_provider_resolves_explicit_default_and_fallback_printers()
    -> Result<(), Box<dyn std::error::Error>> {
        let store: Arc<dyn CredentialStore> = Arc::new(InMemoryCredentialStore::new());
        let fleet = FleetConfig::from_toml(
            r#"
schema_version = 1
default_printer = "zeta"

[printers.alpha]
lan_ip = "192.168.1.51"
serial = "01P00A450100001"
model = "bambu-h2c"
backend = "bambu-lan"

[printers.zeta]
lan_ip = "192.168.1.52"
serial = "01P00A450100002"
model = "bambu-h2c"
backend = "bambu-lan"
"#,
        )?;

        let mut backends = Vec::new();
        for profile in ordered_printers(&fleet) {
            let backend = Arc::new(BambuLanBackend::from_profile(profile, Arc::clone(&store))?);
            backends.push((profile.id.to_string(), backend));
        }

        // 1. Explicit default_printer takes precedence over alphabetical order.
        let provider = FleetCameraStreamProvider::new(
            backends.clone(),
            fleet.default_printer.as_ref().map(ToString::to_string),
        );
        let (resolved_default_id, resolved_default_backend) = provider.resolve_backend(None)?;
        assert_eq!(resolved_default_id, "zeta");
        assert!(format!("{resolved_default_backend:?}").contains("192.168.1.52"));

        let (resolved_blank_id, _) = provider.resolve_backend(Some("   "))?;
        assert_eq!(resolved_blank_id, "zeta");

        let (resolved_alpha_id, resolved_alpha_backend) =
            provider.resolve_backend(Some("alpha"))?;
        assert_eq!(resolved_alpha_id, "alpha");
        assert!(format!("{resolved_alpha_backend:?}").contains("192.168.1.51"));

        assert!(matches!(
            provider.resolve_backend(Some("missing")),
            Err(PrintError::ConfigError(_))
        ));

        // 2. Without default_printer, None resolves to the first registered printer.
        let fallback_provider = FleetCameraStreamProvider::new(backends, None);
        let (fallback_id, _) = fallback_provider.resolve_backend(None)?;
        assert_eq!(fallback_id, "zeta");

        // 3. CameraStreamProvider trait methods fail closed on unknown ID and empty fleet.
        let dir = temp_dir("cam-provider")?;
        let writer = Arc::new(ShmCameraWriter::create_in(&dir, 4096)?);
        let dyn_provider: Arc<dyn CameraStreamProvider> = Arc::new(provider);
        assert!(matches!(
            dyn_provider.start_camera_stream(Some("missing")).await,
            Err(PrintError::ConfigError(_))
        ));
        assert!(matches!(
            dyn_provider
                .start_camera_stream_to_shm(Some("missing"), Arc::clone(&writer))
                .await,
            Err(PrintError::ConfigError(_))
        ));

        let empty_provider: Arc<dyn CameraStreamProvider> =
            Arc::new(FleetCameraStreamProvider::new(Vec::new(), None));
        assert!(matches!(
            empty_provider.start_camera_stream(None).await,
            Err(PrintError::ConfigError(_))
        ));
        assert!(matches!(
            empty_provider
                .start_camera_stream_to_shm(None, writer)
                .await,
            Err(PrintError::ConfigError(_))
        ));

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
