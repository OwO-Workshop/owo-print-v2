// SPDX-License-Identifier: Apache-2.0

//! Typed error definitions for OwO Print core domain operations.

use thiserror::Error;

use crate::core::lan_ip::LanIpError;
use crate::core::printer_id::PrinterIdError;

/// Top-level error type for OwO Print core domain, firewall, config, and backend operations.
#[derive(Debug, Error)]
pub enum PrintError {
    /// Address is a valid literal but outside the RFC 1918 / link-local allowlist.
    #[error("non-LAN address rejected fail-closed: {0}")]
    NonLanAddressRejected(String),

    /// Address or port is malformed (empty, padded, not an IP literal, zero port).
    #[error("invalid LAN address: {0}")]
    InvalidLanAddress(String),

    /// Access code fails the length or charset check.
    #[error("invalid printer access code: {0}")]
    InvalidAccessCode(String),

    /// Keychain lookup or store failed, or the serial used as its account is invalid.
    #[error("keychain error: {0}")]
    KeychainError(String),

    /// Configuration TOML is oversized, unparsable, or violates the schema.
    #[error("configuration error: {0}")]
    ConfigError(String),

    /// Printer refused a LAN command because Developer Mode (or ACS access) is off.
    #[error("printer developer mode required: {0}")]
    DeveloperModeRequired(String),

    /// Printer refused the camera stream because LAN liveview is off.
    #[error("printer LAN liveview disabled: {0}")]
    LanLiveviewDisabled(String),

    /// Printer TLS certificate SHA-256 differs from the pinned fingerprint.
    #[error("TLS certificate pin mismatch (expected {expected}, got {actual})")]
    TlsPinMismatch {
        /// Pinned fingerprint from config.
        expected: String,
        /// Fingerprint the printer presented.
        actual: String,
    },

    /// AMS/Vortek mapping names a slot or unit the printer does not have.
    #[error("invalid AMS filament mapping: {0}")]
    InvalidAmsMapping(String),

    /// Temperature, G-code, or staging cap refused a physical action.
    #[error("physical safety check rejected: {0}")]
    SafetyRejected(String),

    /// The backend does not support this operation yet; fails closed.
    #[error("not implemented: {0}")]
    NotImplemented(String),

    /// Printer or internal channel broke protocol: closed channel, poisoned lock, bad reply.
    #[error("printer protocol error: {0}")]
    ProtocolError(String),

    /// Camera decoder binary (`ffmpeg`) is not installed, so RTSPS video cannot be decoded.
    #[error("camera decoder missing: {0}")]
    DecoderMissing(String),

    /// macOS 15+ Local Network privacy blocked LAN communication with the printer.
    #[error("macOS Local Network permission denied: {0}")]
    LocalNetworkDenied(String),

    /// Underlying file or socket I/O failed.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Printer id failed validation.
    #[error(transparent)]
    PrinterId(#[from] PrinterIdError),

    /// IP literal failed LAN validation.
    #[error(transparent)]
    LanIp(#[from] LanIpError),
}
