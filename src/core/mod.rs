// SPDX-License-Identifier: Apache-2.0

//! Core LAN-only 3D printer domain types, fail-closed validators, credentials, config,
//! physical safety, and `PrinterBackend` trait.

pub mod backend;
pub mod config;
pub mod credentials;
pub mod domain;
pub mod error;
pub mod lan_guard;
pub mod lan_ip;
pub mod local_network;
pub mod printer_id;
pub mod safety;

pub use backend::{CameraFrameStream, PrinterBackend, ProgressCallback};
pub use config::{
    CameraProtocol, DEFAULT_CONFIG_REL_PATH, DaemonConfig, FleetConfig, MAX_CONFIG_TOML_BYTES,
    PRINT_SCHEMA_VERSION, PrinterBackendKind, PrinterProfile, SafetyConfig, SlicerBackendKind,
    SlicerConfig, default_config_path,
};
#[cfg(target_os = "macos")]
pub use credentials::MacOsKeychainStore;
pub use credentials::{
    AccessCode, CredentialStore, DEFAULT_KEYCHAIN_SERVICE, InMemoryCredentialStore,
    MAX_PRINTER_SERIAL_LEN, MIN_PRINTER_SERIAL_LEN, validate_printer_serial,
};
pub use domain::{
    AMS_SLOTS_PER_UNIT, AmsMapping, AmsSlotRef, AmsUnit, CameraFrame, CameraFrameFormat,
    EXTERNAL_SPOOL_TRAY_ID, FilamentTray, GcodeState, HmsAlert, HmsSeverity, HolderLabel,
    LEGACY_UNUSED_AMS_INDEX, LightMode, LightStates, MAX_TELEMETRY_AGE, NozzleState,
    PrinterCommand, PrinterModel, PrinterTelemetry, ProjectFileRequest, SpeedProfile,
    UNUSED_AMS_SLOT_REF, UploadTarget, UploadedProjectFile, VORTEK_MAX_SLOT, VORTEK_MIN_SLOT,
    VortekHolderPosition, VortekHolderState, VortekRackState, VortekSlot,
    hms_indicates_filament_runout, hms_indicates_spaghetti, is_filament_runout_hms,
    is_spaghetti_hms,
};
pub use error::PrintError;
pub use lan_guard::{LanGuard, LanIp, LanSocketAddr};
pub use lan_ip::{LanIpError, LanIpValidator, LanPrinterIp};
pub use local_network::{
    DEFAULT_PREFLIGHT_TIMEOUT, DNS_SERVICE_ERR_POLICY_DENIED, LOCAL_NETWORK_PERMISSION_ID,
    LOCAL_NETWORK_SETTINGS_PATH, LOCAL_NETWORK_SETTINGS_URL, LocalNetworkPreflightReport,
    LocalNetworkStatus, MAX_PREFLIGHT_TIMEOUT, NwConnectionState, NwErrorDomain, PRINT_BUNDLE_ID,
    PermReportDelivery, build_auth_perm_report_params, build_auth_perm_report_service_call,
    clamp_preflight_timeout, classify_nw_transition, format_local_network_denied_message,
    is_local_network_denied_errno, is_local_network_denied_io,
    local_network_denied_message_for_io, preflight_local_network,
    preflight_local_network_blocking, report_local_network_permission_best_effort,
    translate_lan_io_error, translate_print_error,
};
pub use printer_id::{PrinterId, PrinterIdError};
pub use safety::{
    GCODE_HARD_BLOCKLIST, GcodeFilter, MAX_GCODE_LINE_BYTES, MAX_GCODE_LINES, TempCaps,
};
