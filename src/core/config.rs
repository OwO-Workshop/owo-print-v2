// SPDX-License-Identifier: Apache-2.0

//! Non-secret `~/.owo/products/print/config.toml` loader:
//! `schema_version`, `default_printer`, `[safety]`, `[daemon]`, `[slicer]` and a
//! `[printers.<id>]` map. Access Codes are never accepted here (`#[serde(deny_unknown_fields)]`).

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Deserializer, Serialize};

use crate::core::credentials::{
    AccessCode, CredentialStore, store_and_verify_access_code, validate_keychain_account,
    validate_printer_serial,
};
use crate::core::domain::{PrinterId, PrinterModel};
use crate::core::error::PrintError;
use crate::core::lan_guard::{LanGuard, LanIp};

/// Relative path under `$HOME` for the OwO Print v2 configuration file.
pub const DEFAULT_CONFIG_REL_PATH: &str = ".owo/products/print/config.toml";

/// Relative path under `$OWO_HOME` (or `~/.owo`) for the OwO Print v2 configuration file.
pub const OWO_HOME_CONFIG_REL_PATH: &str = "products/print/config.toml";

/// Default maximum decoded camera frame size (`16 MiB`, sufficient for 720p/1080p RGBA8 frames).
pub const DEFAULT_CAMERA_FRAME_MAX_BYTES: u64 = 16 * 1024 * 1024;

/// Upper bound accepted for `[daemon].camera_frame_max_bytes` (`64 MiB`).
pub const MAX_CAMERA_FRAME_MAX_BYTES: u64 = 64 * 1024 * 1024;

static CONFIG_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Resolves the OwO home directory (`$OWO_HOME` if non-empty, else `$HOME/.owo`).
#[must_use]
pub fn resolve_owo_home() -> Option<PathBuf> {
    if let Some(owo_home) = std::env::var_os("OWO_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(owo_home));
    }
    std::env::var_os("HOME")
        .filter(|h| !h.is_empty())
        .map(|h| PathBuf::from(h).join(".owo"))
}

/// Expands `${OWO_HOME}` (and leading `$OWO_HOME`) in `raw` using `owo_home` when provided.
#[must_use]
pub fn expand_owo_home_with(raw: &str, owo_home: Option<&Path>) -> PathBuf {
    let Some(root) = owo_home else {
        return PathBuf::from(raw);
    };
    let root_str = root.to_string_lossy();
    if raw.contains("${OWO_HOME}") {
        return PathBuf::from(raw.replace("${OWO_HOME}", &root_str));
    }
    if raw == "$OWO_HOME" {
        return root.to_path_buf();
    }
    if let Some(rest) = raw.strip_prefix("$OWO_HOME/") {
        return root.join(rest.trim_start_matches('/'));
    }
    PathBuf::from(raw)
}

/// Expands `${OWO_HOME}` (and leading `$OWO_HOME`) in `path` using [`resolve_owo_home`].
#[must_use]
pub fn expand_owo_home(path: &Path) -> PathBuf {
    let Some(raw) = path.to_str() else {
        return path.to_path_buf();
    };
    expand_owo_home_with(raw, resolve_owo_home().as_deref())
}

/// Returns `${OWO_HOME}/products/print/config.toml` (or `~/.owo/products/print/config.toml`).
#[must_use]
pub fn default_config_path() -> Option<PathBuf> {
    resolve_owo_home().map(|root| root.join(OWO_HOME_CONFIG_REL_PATH))
}

/// Maximum accepted byte size of a fleet configuration TOML document (256 KiB).
pub const MAX_CONFIG_TOML_BYTES: usize = 256 * 1024;

/// The only `schema_version` this loader accepts.
pub const PRINT_SCHEMA_VERSION: u32 = 1;

/// Maximum number of configured `[slicer].allowed_input_roots` entries.
pub const MAX_ALLOWED_INPUT_ROOTS: usize = 16;

/// Maximum byte length of a configured workspace or slicer path.
const MAX_CONFIG_PATH_BYTES: usize = 512;

/// Sensitive macOS/Unix system prefixes refused as workspace input roots or slicer data dirs.
const SENSITIVE_SYSTEM_DIRS: [&str; 10] = [
    "/System",
    "/etc",
    "/private/etc",
    "/var",
    "/private/var",
    "/usr",
    "/bin",
    "/sbin",
    "/Library",
    "/dev",
];

/// Returns `true` when `path` is `/` or equal to / nested under a sensitive system directory.
#[must_use]
pub fn is_sensitive_system_dir(path: &Path) -> bool {
    path == Path::new("/")
        || SENSITIVE_SYSTEM_DIRS
            .iter()
            .any(|dir| path.starts_with(dir))
}

/// Required hexadecimal string length of a pinned SHA-256 TLS certificate fingerprint.
const SHA256_HEX_LEN: usize = 64;

/// `printerProfile.model` values the schema allows.
const SCHEMA_MODELS: [&str; 6] = [
    "bambu-h2c",
    "bambu-h2d",
    "bambu-x1c",
    "bambu-p1s",
    "bambu-a1",
    "custom",
];

/// Default LAN MQTT-over-TLS port.
const DEFAULT_MQTT_PORT: u16 = 8883;

/// Default LAN Implicit FTPS port.
const DEFAULT_FTPS_PORT: u16 = 990;

/// Local camera stream transport protocol selection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CameraProtocol {
    /// Pick by model: RTSPS for H2C/H2D/X1, legacy JPEG for P1/A1.
    #[default]
    Auto,
    /// RTSPS on `:322`.
    Rtsps322,
    /// JPEG-over-TLS on `:6000`.
    LegacyJpeg6000,
}

/// LAN protocol adapter a printer profile asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PrinterBackendKind {
    /// Bambu LAN Only + Developer Mode: MQTT `:8883`, FTPS `:990`, local camera.
    BambuLan,
}

/// Headless slicer CLI named by `[slicer].backend`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SlicerBackendKind {
    /// Auto-discover installed slicer (OrcaSlicer, falling back to BambuStudio).
    #[default]
    Auto,
    /// OrcaSlicer CLI (falling back to BambuStudio when absent).
    OrcaSlicer,
    /// BambuStudio CLI.
    BambuStudio,
}

/// Returns `true` if `model` is one of the supported `config.toml` schema model values.
#[must_use]
pub fn is_supported_schema_model(model: &str) -> bool {
    SCHEMA_MODELS.contains(&model)
}

/// Non-secret LAN printer profile. Access codes are strictly prohibited here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrinterProfile {
    pub id: PrinterId,
    pub name: String,
    pub serial: String,
    pub model: PrinterModel,
    pub backend: PrinterBackendKind,
    pub lan_ip: LanIp,
    pub mqtt_port: u16,
    pub ftps_port: u16,
    pub camera_port: Option<u16>,
    pub tls_cert_sha256: Option<String>,
    pub keychain_account: Option<String>,
    pub vortek_hotends: Option<u8>,
    pub ams_units: Option<u8>,
    pub machine_profile: Option<String>,
}

impl PrinterProfile {
    /// Returns the Keychain account lookup key (`keychain_account` override or `serial`).
    #[must_use]
    pub fn credential_key(&self) -> &str {
        self.keychain_account.as_deref().unwrap_or(&self.serial)
    }

    /// Returns the canonical `config.toml` schema model string for this printer.
    #[must_use]
    pub fn schema_model_str(&self) -> &'static str {
        match self.model {
            PrinterModel::H2C => "bambu-h2c",
            PrinterModel::H2D => "bambu-h2d",
            PrinterModel::X1C => "bambu-x1c",
            PrinterModel::P1S => "bambu-p1s",
            PrinterModel::A1 => "bambu-a1",
            _ => "custom",
        }
    }
}

/// `[safety]`: LAN-only hard invariants plus opt-in approval settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SafetyConfig {
    pub lan_only: bool,
    pub allow_public_ips: bool,
    pub require_approval_for_physical_actions: bool,
    pub approval_ttl_secs: u64,
    pub require_live_bed_frame: bool,
}

impl Default for SafetyConfig {
    fn default() -> Self {
        Self {
            lan_only: true,
            allow_public_ips: false,
            require_approval_for_physical_actions: false,
            approval_ttl_secs: 180,
            require_live_bed_frame: false,
        }
    }
}

/// `[daemon]`: `owo-printd` idle and connection bounds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DaemonConfig {
    pub idle_timeout_secs: u64,
    pub camera_frame_max_bytes: u64,
    pub connect_timeout_ms: u64,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            idle_timeout_secs: 600,
            camera_frame_max_bytes: DEFAULT_CAMERA_FRAME_MAX_BYTES,
            connect_timeout_ms: 3000,
        }
    }
}

/// `[slicer]`: local headless slicer CLI settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SlicerConfig {
    pub backend: SlicerBackendKind,
    pub binary_path: Option<String>,
    pub profiles_dir: Option<String>,
    pub default_machine_profile: Option<String>,
    pub default_process_profile: Option<String>,
    pub default_filament_profile: Option<String>,
    pub output_dir: Option<String>,
    pub timeout_secs: u64,
    pub allowed_input_roots: Vec<PathBuf>,
    pub data_dir: Option<PathBuf>,
}

impl Default for SlicerConfig {
    fn default() -> Self {
        Self {
            backend: SlicerBackendKind::Auto,
            binary_path: None,
            profiles_dir: None,
            default_machine_profile: None,
            default_process_profile: None,
            default_filament_profile: None,
            output_dir: None,
            timeout_secs: 300,
            allowed_input_roots: Vec::new(),
            data_dir: None,
        }
    }
}

/// Top-level non-secret `config.toml` (`~/.owo/products/print/config.toml`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FleetConfig {
    pub schema_version: u32,
    #[serde(default)]
    pub default_printer: Option<PrinterId>,
    #[serde(default)]
    pub safety: SafetyConfig,
    #[serde(default)]
    pub daemon: DaemonConfig,
    #[serde(default)]
    pub slicer: SlicerConfig,
    #[serde(default, deserialize_with = "printers_from_map")]
    pub printers: Vec<PrinterProfile>,
}

impl Default for FleetConfig {
    fn default() -> Self {
        Self {
            schema_version: PRINT_SCHEMA_VERSION,
            default_printer: None,
            safety: SafetyConfig::default(),
            daemon: DaemonConfig::default(),
            slicer: SlicerConfig::default(),
            printers: Vec::new(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrinterProfileToml {
    label: Option<String>,
    lan_ip: LanIp,
    serial: String,
    model: String,
    backend: PrinterBackendKind,
    #[serde(rename = "developer_mode")]
    _developer_mode: Option<bool>,
    mqtt_port: Option<u16>,
    ftps_port: Option<u16>,
    camera_port: Option<u16>,
    tls_cert_sha256: Option<String>,
    keychain_account: Option<String>,
    vortek_hotends: Option<u8>,
    ams_units: Option<u8>,
    machine_profile: Option<String>,
}

fn printers_from_map<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<PrinterProfile>, D::Error> {
    let raw = BTreeMap::<PrinterId, PrinterProfileToml>::deserialize(d)?;
    raw.into_iter()
        .map(|(id, p)| to_profile(id, p).map_err(serde::de::Error::custom))
        .collect()
}

fn to_profile(id: PrinterId, p: PrinterProfileToml) -> Result<PrinterProfile, String> {
    let err = |msg: &str| format!("printer '{id}': {msg}");
    if !SCHEMA_MODELS.contains(&p.model.as_str()) {
        return Err(err(&format!("model must be one of {SCHEMA_MODELS:?}")));
    }
    if [p.mqtt_port, p.ftps_port, p.camera_port].contains(&Some(0)) {
        return Err(err("ports must be 1..=65535"));
    }
    if p.label
        .as_ref()
        .is_some_and(|l| l.is_empty() || l.chars().count() > 64)
    {
        return Err(err("label must be 1..=64 characters"));
    }
    if let Some(ref acct) = p.keychain_account {
        validate_keychain_account(acct).map_err(|_| {
            err("keychain_account must match ^[a-z0-9][a-z0-9._-]{0,63}$")
        })?;
    }
    if p.vortek_hotends.is_some_and(|n| !(1..=12).contains(&n)) {
        return Err(err("vortek_hotends must be 1..=12"));
    }
    if p.ams_units.is_some_and(|n| n > 4) {
        return Err(err("ams_units must be 0..=4"));
    }
    if p.machine_profile
        .as_ref()
        .is_some_and(|m| m.is_empty() || m.len() > 256)
    {
        return Err(err("machine_profile must be 1..=256 bytes"));
    }
    Ok(PrinterProfile {
        name: p.label.unwrap_or_else(|| id.to_string()),
        id,
        serial: p.serial,
        model: PrinterModel::parse(&p.model),
        backend: p.backend,
        lan_ip: p.lan_ip,
        mqtt_port: p.mqtt_port.unwrap_or(DEFAULT_MQTT_PORT),
        ftps_port: p.ftps_port.unwrap_or(DEFAULT_FTPS_PORT),
        camera_port: p.camera_port,
        tls_cert_sha256: p.tls_cert_sha256,
        keychain_account: p.keychain_account,
        vortek_hotends: p.vortek_hotends,
        ams_units: p.ams_units,
        machine_profile: p.machine_profile,
    })
}

fn in_range(field: &str, value: u64, lo: u64, hi: u64) -> Result<(), PrintError> {
    if (lo..=hi).contains(&value) {
        return Ok(());
    }
    Err(PrintError::ConfigError(format!(
        "{field} must be {lo}..={hi} (got {value})"
    )))
}

fn opt_len(field: &str, value: Option<&String>, max: usize) -> Result<(), PrintError> {
    match value {
        Some(v) if v.is_empty() || v.len() > max => Err(PrintError::ConfigError(format!(
            "{field} must be 1..={max} bytes"
        ))),
        _ => Ok(()),
    }
}

fn validate_workspace_dir(field: &str, path: &Path) -> Result<(), PrintError> {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty()
        || bytes.len() > MAX_CONFIG_PATH_BYTES
        || bytes.iter().any(|&b| b < 0x20 || b == 0x7F)
    {
        return Err(PrintError::ConfigError(format!(
            "{field} must be 1..={MAX_CONFIG_PATH_BYTES} bytes without control characters"
        )));
    }
    if !path.is_absolute() {
        return Err(PrintError::ConfigError(format!(
            "{field} must be an absolute path"
        )));
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(PrintError::ConfigError(format!(
            "{field} must not contain '..' path traversal"
        )));
    }
    if is_sensitive_system_dir(path) {
        return Err(PrintError::ConfigError(format!(
            "{field} must not point to '/' or a sensitive system directory"
        )));
    }
    Ok(())
}

impl FleetConfig {
    /// Parses and validates a `config.toml` document (capped at `MAX_CONFIG_TOML_BYTES`).
    pub fn from_toml(raw: &str) -> Result<Self, PrintError> {
        if raw.len() > MAX_CONFIG_TOML_BYTES {
            return Err(PrintError::ConfigError(format!(
                "fleet configuration exceeds maximum size of {MAX_CONFIG_TOML_BYTES} bytes (got {})",
                raw.len()
            )));
        }
        // Use `err.message()` (never `err.to_string()`) so raw TOML lines containing accidentally
        // pasted secrets (e.g. `access_code = "..."`) are never echoed in error messages or logs.
        let config: Self = toml::from_str(raw)
            .map_err(|err| PrintError::ConfigError(err.message().to_owned()))?;
        config.validate()?;
        Ok(config)
    }

    /// Pure invariant check for schema version, section bounds, ID/serial uniqueness,
    /// TLS pin format, strict LAN addressing, and `default_printer` resolution.
    pub fn validate(&self) -> Result<(), PrintError> {
        self.validate_sections()?;
        let strict_guard = LanGuard::strict();
        let mut seen_ids = HashSet::with_capacity(self.printers.len());
        let mut seen_serials = HashSet::with_capacity(self.printers.len());

        for profile in &self.printers {
            if !seen_ids.insert(&profile.id) {
                return Err(PrintError::ConfigError(format!(
                    "duplicate printer id in fleet configuration: {}",
                    profile.id
                )));
            }

            if profile.name.trim().is_empty() || profile.name.chars().count() > 64 {
                return Err(PrintError::ConfigError(format!(
                    "printer '{}' label/name must be 1..=64 non-blank characters",
                    profile.id
                )));
            }

            validate_printer_serial(&profile.serial).map_err(|err| {
                PrintError::ConfigError(format!("printer '{}': {err}", profile.id))
            })?;

            if !seen_serials.insert(profile.serial.as_str()) {
                return Err(PrintError::ConfigError(format!(
                    "duplicate printer serial in fleet configuration: {}",
                    profile.serial
                )));
            }

            if let PrinterModel::Unknown(ref raw_model) = profile.model
                && raw_model.trim().is_empty()
            {
                return Err(PrintError::ConfigError(format!(
                    "printer '{}' model must not be empty",
                    profile.id
                )));
            }

            strict_guard
                .validate_ip(IpAddr::V4(profile.lan_ip.addr()))
                .map_err(|err| {
                    PrintError::ConfigError(format!(
                        "printer '{}' lan_ip failed strict LAN guard: {err}",
                        profile.id
                    ))
                })?;

            if let Some(ref pin) = profile.tls_cert_sha256
                && (pin.len() != SHA256_HEX_LEN || !pin.bytes().all(|b| b.is_ascii_hexdigit()))
            {
                return Err(PrintError::ConfigError(format!(
                    "printer '{}' tls_cert_sha256 must be exactly {SHA256_HEX_LEN} hex characters",
                    profile.id
                )));
            }

            if let Some(ref acct) = profile.keychain_account {
                validate_keychain_account(acct).map_err(|err| {
                    PrintError::ConfigError(format!("printer '{}': {err}", profile.id))
                })?;
            }

            if profile.mqtt_port == 0 || profile.ftps_port == 0 || profile.camera_port == Some(0) {
                return Err(PrintError::ConfigError(format!(
                    "printer '{}' ports must be 1..=65535",
                    profile.id
                )));
            }

            if profile.vortek_hotends.is_some_and(|n| !(1..=12).contains(&n)) {
                return Err(PrintError::ConfigError(format!(
                    "printer '{}' vortek_hotends must be 1..=12",
                    profile.id
                )));
            }

            if profile.ams_units.is_some_and(|n| n > 4) {
                return Err(PrintError::ConfigError(format!(
                    "printer '{}' ams_units must be 0..=4",
                    profile.id
                )));
            }

            if profile
                .machine_profile
                .as_ref()
                .is_some_and(|m| m.is_empty() || m.len() > 256)
            {
                return Err(PrintError::ConfigError(format!(
                    "printer '{}' machine_profile must be 1..=256 bytes",
                    profile.id
                )));
            }
        }

        if let Some(ref default_id) = self.default_printer
            && !seen_ids.contains(default_id)
        {
            return Err(PrintError::ConfigError(format!(
                "default_printer '{default_id}' does not match any configured printer"
            )));
        }

        Ok(())
    }

    fn validate_sections(&self) -> Result<(), PrintError> {
        if self.schema_version != PRINT_SCHEMA_VERSION {
            return Err(PrintError::ConfigError(format!(
                "schema_version must be {PRINT_SCHEMA_VERSION} (got {})",
                self.schema_version
            )));
        }
        let s = &self.safety;
        if !s.lan_only || s.allow_public_ips {
            return Err(PrintError::ConfigError(
                "[safety] lan_only = true and allow_public_ips = false are fixed".to_owned(),
            ));
        }
        in_range("safety.approval_ttl_secs", s.approval_ttl_secs, 30, 600)?;
        let d = &self.daemon;
        in_range("daemon.idle_timeout_secs", d.idle_timeout_secs, 0, 86_400)?;
        in_range(
            "daemon.camera_frame_max_bytes",
            d.camera_frame_max_bytes,
            65_536,
            MAX_CAMERA_FRAME_MAX_BYTES,
        )?;
        in_range(
            "daemon.connect_timeout_ms",
            d.connect_timeout_ms,
            250,
            15_000,
        )?;
        let sl = &self.slicer;
        for (field, value, max) in [
            ("slicer.binary_path", &sl.binary_path, 512),
            ("slicer.profiles_dir", &sl.profiles_dir, 512),
            ("slicer.output_dir", &sl.output_dir, 512),
            (
                "slicer.default_machine_profile",
                &sl.default_machine_profile,
                256,
            ),
            (
                "slicer.default_process_profile",
                &sl.default_process_profile,
                256,
            ),
            (
                "slicer.default_filament_profile",
                &sl.default_filament_profile,
                256,
            ),
        ] {
            opt_len(field, value.as_ref(), max)?;
        }
        in_range("slicer.timeout_secs", sl.timeout_secs, 10, 1800)?;
        if sl.allowed_input_roots.len() > MAX_ALLOWED_INPUT_ROOTS {
            return Err(PrintError::ConfigError(format!(
                "slicer.allowed_input_roots may contain at most {MAX_ALLOWED_INPUT_ROOTS} entries (got {})",
                sl.allowed_input_roots.len()
            )));
        }
        for root in &sl.allowed_input_roots {
            validate_workspace_dir("slicer.allowed_input_roots", root)?;
        }
        if let Some(ref data_dir) = sl.data_dir {
            validate_workspace_dir("slicer.data_dir", data_dir)?;
        }
        Ok(())
    }

    /// Serializes this validated non-secret `FleetConfig` to canonical TOML.
    pub fn to_toml(&self) -> Result<String, PrintError> {
        self.validate()?;
        let mut printers = BTreeMap::new();
        for profile in &self.printers {
            let label = (profile.name != profile.id.as_str()).then(|| profile.name.clone());
            printers.insert(
                profile.id.clone(),
                PrinterProfileTomlOut {
                    label,
                    lan_ip: profile.lan_ip,
                    serial: profile.serial.clone(),
                    model: profile.schema_model_str().to_owned(),
                    backend: profile.backend,
                    mqtt_port: profile.mqtt_port,
                    ftps_port: profile.ftps_port,
                    camera_port: profile.camera_port,
                    tls_cert_sha256: profile.tls_cert_sha256.clone(),
                    keychain_account: profile.keychain_account.clone(),
                    vortek_hotends: profile.vortek_hotends,
                    ams_units: profile.ams_units,
                    machine_profile: profile.machine_profile.clone(),
                },
            );
        }
        let doc = FleetConfigTomlOut {
            schema_version: self.schema_version,
            default_printer: self.default_printer.clone(),
            safety: self.safety.clone(),
            daemon: self.daemon.clone(),
            slicer: self.slicer.clone(),
            printers,
        };
        let rendered = toml::to_string_pretty(&doc)
            .map_err(|err| PrintError::ConfigError(format!("failed to serialize config: {err}")))?;
        if rendered.len() > MAX_CONFIG_TOML_BYTES {
            return Err(PrintError::ConfigError(format!(
                "serialized config exceeds maximum size of {MAX_CONFIG_TOML_BYTES} bytes"
            )));
        }
        Ok(rendered)
    }

    /// Loads and validates `config.toml` from disk, rejecting symlinks and oversized files.
    /// Returns `Err(PrintError::Io(err))` with `ErrorKind::NotFound` when the file is absent.
    pub fn load_from_file(path: &Path) -> Result<Self, PrintError> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(|err| match err.raw_os_error() {
                Some(libc::ELOOP) => PrintError::ConfigError(format!(
                    "config path '{}' must not be a symlink",
                    path.display()
                )),
                _ => PrintError::Io(err),
            })?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(PrintError::ConfigError(format!(
                "config path '{}' must be a regular file",
                path.display()
            )));
        }
        let cap = u64::try_from(MAX_CONFIG_TOML_BYTES).unwrap_or(u64::MAX);
        if meta.len() > cap {
            return Err(PrintError::ConfigError(format!(
                "fleet configuration exceeds maximum size of {MAX_CONFIG_TOML_BYTES} bytes"
            )));
        }
        let mut raw = String::new();
        file.take(cap.saturating_add(1))
            .read_to_string(&mut raw)
            .map_err(|err| {
                if err.kind() == io::ErrorKind::InvalidData {
                    PrintError::ConfigError(format!(
                        "config file '{}' is not valid UTF-8",
                        path.display()
                    ))
                } else {
                    PrintError::Io(err)
                }
            })?;
        Self::from_toml(&raw)
    }

    /// Saves `self` atomically to `path` (`0700` newly created dirs, `0600` file, symlink-safe)
    /// and verifies the staged file round-trips through [`Self::load_from_file`] before replacing `path`.
    pub fn save_to_file(&self, path: &Path) -> Result<(), PrintError> {
        let rendered = self.to_toml()?;
        let _ = Self::from_toml(&rendered)?;
        validate_config_target(path)?;

        let parent = match path.parent() {
            Some(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new("."),
        };
        ensure_config_parent_dir(parent)?;

        let seq = CONFIG_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".config.toml.tmp.{}.{seq}", std::process::id());
        let tmp_path = parent.join(tmp_name);

        let write_result = (|| -> Result<(), PrintError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp_path)?;
            file.write_all(rendered.as_bytes())?;
            file.set_permissions(Permissions::from_mode(0o600))?;
            file.sync_all()?;
            drop(file);
            // Verify full round-trip on the staged file BEFORE replacing any existing config.toml.
            let _verified = Self::load_from_file(&tmp_path)?;
            fs::rename(&tmp_path, path)?;
            Ok(())
        })();

        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(err);
        }

        Ok(())
    }

    /// Inserts or replaces a printer profile, optionally marking it as `default_printer`,
    /// validating the entire config before committing the change.
    pub fn upsert_printer(
        &mut self,
        profile: PrinterProfile,
        set_default: bool,
    ) -> Result<(), PrintError> {
        let mut candidate = self.clone();
        if let Some(existing) = candidate.printers.iter_mut().find(|p| p.id == profile.id) {
            *existing = profile.clone();
        } else {
            candidate.printers.push(profile.clone());
        }
        if set_default || candidate.default_printer.is_none() {
            candidate.default_printer = Some(profile.id);
        }
        candidate.validate()?;
        *self = candidate;
        Ok(())
    }
}

#[derive(Serialize)]
struct FleetConfigTomlOut {
    schema_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_printer: Option<PrinterId>,
    safety: SafetyConfig,
    daemon: DaemonConfig,
    slicer: SlicerConfig,
    printers: BTreeMap<PrinterId, PrinterProfileTomlOut>,
}

#[derive(Serialize)]
struct PrinterProfileTomlOut {
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    lan_ip: LanIp,
    serial: String,
    model: String,
    backend: PrinterBackendKind,
    mqtt_port: u16,
    ftps_port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    camera_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_cert_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    keychain_account: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    vortek_hotends: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ams_units: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    machine_profile: Option<String>,
}

fn validate_config_target(path: &Path) -> Result<(), PrintError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.is_file())
    {
        return Err(PrintError::ConfigError(format!(
            "config path '{}' must be a regular non-symlink file",
            path.display()
        )));
    }
    Ok(())
}

fn ensure_config_parent_dir(parent: &Path) -> Result<(), PrintError> {
    match fs::metadata(parent) {
        Ok(meta) if meta.is_dir() => Ok(()),
        Ok(_) => Err(PrintError::ConfigError(format!(
            "config parent '{}' is not a directory",
            parent.display()
        ))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => ensure_private_dir(parent),
        Err(err) => Err(PrintError::Io(err)),
    }
}

/// Ensures `dir` exists as a non-symlink directory with owner-only `0700` permissions,
/// applying `fchmod` via an `O_NOFOLLOW | O_DIRECTORY` file descriptor to avoid symlink races.
pub fn ensure_private_dir(dir: &Path) -> Result<(), PrintError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(PrintError::ConfigError(format!(
                    "directory '{}' must be a regular non-symlink directory",
                    dir.display()
                )));
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)?;
        }
        Err(err) => return Err(PrintError::Io(err)),
    }

    let dir_fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(dir)
        .map_err(|err| match err.raw_os_error() {
            Some(libc::ELOOP | libc::ENOTDIR) => PrintError::ConfigError(format!(
                "directory '{}' must be a regular non-symlink directory",
                dir.display()
            )),
            _ => PrintError::Io(err),
        })?;
    if dir_fd.metadata()?.permissions().mode() & 0o777 != 0o700 {
        dir_fd.set_permissions(Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Result of checking Keychain credential presence for a single configured printer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PrinterCredentialCheck {
    pub printer_id: PrinterId,
    pub account_key: String,
    pub present: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Checks credential presence for every printer in `config` without reading or returning secrets.
#[must_use]
pub fn check_printer_credentials(
    config: &FleetConfig,
    store: &dyn CredentialStore,
) -> Vec<PrinterCredentialCheck> {
    config
        .printers
        .iter()
        .map(|profile| {
            let key = profile.credential_key().to_owned();
            match store.has_access_code(&key) {
                Ok(present) => PrinterCredentialCheck {
                    printer_id: profile.id.clone(),
                    account_key: key,
                    present,
                    error: None,
                },
                Err(err) => PrinterCredentialCheck {
                    printer_id: profile.id.clone(),
                    account_key: key,
                    present: false,
                    error: Some(err.to_string()),
                },
            }
        })
        .collect()
}

/// Onboards or updates a printer: validates config, stores and verifies the access code in `store`
/// (never writing secrets to TOML), atomically writes `0600` `config.toml` under `0700` dirs, and
/// verifies the saved config round-trips cleanly.
pub fn onboard_printer_profile(
    config_path: &Path,
    profile: PrinterProfile,
    access_code: &AccessCode,
    set_default: bool,
    store: &dyn CredentialStore,
) -> Result<FleetConfig, PrintError> {
    validate_config_target(config_path)?;
    let mut config = match FleetConfig::load_from_file(config_path) {
        Ok(existing) => existing,
        Err(PrintError::Io(err)) if err.kind() == io::ErrorKind::NotFound => FleetConfig::default(),
        Err(err) => return Err(err),
    };
    let key = profile.credential_key().to_owned();
    config.upsert_printer(profile, set_default)?;
    let _ = config.to_toml()?;

    let had_existing_key = store.has_access_code(&key).unwrap_or(false);
    store_and_verify_access_code(store, &key, access_code)?;
    if let Err(err) = config.save_to_file(config_path) {
        if !had_existing_key {
            let _ = store.delete_access_code(&key);
        }
        return Err(err);
    }
    Ok(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_rejects_access_code_in_toml_fail_closed() {
        let bad = r#"
schema_version = 1

[printers.h2c]
lan_ip = "192.168.1.50"
serial = "01P00A450100001"
model = "bambu-h2c"
backend = "bambu-lan"
access_code = "12345678"
"#;
        let err = FleetConfig::from_toml(bad);
        assert!(matches!(err, Err(PrintError::ConfigError(_))));
    }

    #[test]
    fn expand_owo_home_expands_brace_and_plain_forms() {
        let home = Path::new("/tmp/owo-custom");
        assert_eq!(
            expand_owo_home_with("${OWO_HOME}/global/run/owod.sock", Some(home)),
            PathBuf::from("/tmp/owo-custom/global/run/owod.sock")
        );
        assert_eq!(
            expand_owo_home_with("$OWO_HOME/products/print/config.toml", Some(home)),
            PathBuf::from("/tmp/owo-custom/products/print/config.toml")
        );
        assert_eq!(
            expand_owo_home_with("$OWO_HOME//etc/passwd", Some(home)),
            PathBuf::from("/tmp/owo-custom/etc/passwd")
        );
        assert_eq!(
            expand_owo_home_with("$OWO_HOME", Some(home)),
            PathBuf::from("/tmp/owo-custom")
        );
        assert_eq!(
            expand_owo_home_with("/var/run/owod.sock", Some(home)),
            PathBuf::from("/var/run/owod.sock")
        );
    }

    #[test]
    fn keychain_account_allows_dots_and_len_1_to_64_consistently() -> Result<(), PrintError> {
        for acct in ["a", "h2c", "h2c.lab", "studio_01.h2c-2", &"a".repeat(64)] {
            let raw = format!(
                r#"
schema_version = 1

[printers.h2c]
lan_ip = "192.168.1.50"
serial = "01P00A450100001"
model = "bambu-h2c"
backend = "bambu-lan"
keychain_account = "{acct}"
"#
            );
            let cfg = FleetConfig::from_toml(&raw)?;
            assert_eq!(cfg.printers[0].keychain_account.as_deref(), Some(acct));
            assert_eq!(cfg.printers[0].credential_key(), acct);
        }

        for bad in ["", ".dot", "-dash", "UPPER", "has space", &"a".repeat(65)] {
            let raw = format!(
                r#"
schema_version = 1

[printers.h2c]
lan_ip = "192.168.1.50"
serial = "01P00A450100001"
model = "bambu-h2c"
backend = "bambu-lan"
keychain_account = "{bad}"
"#
            );
            assert!(
                matches!(FleetConfig::from_toml(&raw), Err(PrintError::ConfigError(_))),
                "expected invalid keychain_account to fail: {bad:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn daemon_default_camera_frame_max_bytes_is_at_least_16_mib_and_slicer_defaults_auto()
    -> Result<(), PrintError> {
        let cfg = FleetConfig::default();
        assert!(cfg.daemon.camera_frame_max_bytes >= 16 * 1024 * 1024);
        assert_eq!(cfg.daemon.camera_frame_max_bytes, DEFAULT_CAMERA_FRAME_MAX_BYTES);
        assert_eq!(cfg.slicer.backend, SlicerBackendKind::Auto);
        cfg.validate()?;

        let parsed = FleetConfig::from_toml("schema_version = 1\n[slicer]\nbackend = \"auto\"\n")?;
        assert_eq!(parsed.slicer.backend, SlicerBackendKind::Auto);
        assert_eq!(
            parsed.daemon.camera_frame_max_bytes,
            DEFAULT_CAMERA_FRAME_MAX_BYTES
        );
        Ok(())
    }
}
