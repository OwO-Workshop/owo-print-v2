// SPDX-License-Identifier: Apache-2.0

//! Typed error definitions for headless slicing, `.3mf` inspection, and Vortek slot mapping.

use std::path::PathBuf;

use thiserror::Error;

/// Top-level error type for slicer binary discovery, argv construction, and CLI execution.
#[derive(Debug, Error)]
pub enum SlicerError {
    #[error("no supported slicer binary found (searched: {searched:?})")]
    BinaryNotFound { searched: Vec<PathBuf> },

    #[error("invalid path '{path}': {reason}", path = path.display())]
    InvalidPath { path: PathBuf, reason: String },

    #[error("invalid slicer argument '{field}': {reason}")]
    InvalidArgument { field: &'static str, reason: String },

    #[error(
        "macOS Aqua/WindowServer session unavailable (exit={exit_code:?}, signal={signal:?}): {hint}"
    )]
    AquaSessionUnavailable {
        exit_code: Option<i32>,
        signal: Option<i32>,
        stderr_tail: String,
        hint: String,
    },

    #[error("slicer process timed out after {timeout_secs}s")]
    Timeout {
        timeout_secs: u64,
        stderr_tail: String,
    },

    #[error("slicer process failed (exit={exit_code:?}, signal={signal:?}): {stderr_tail}")]
    ProcessFailed {
        exit_code: Option<i32>,
        signal: Option<i32>,
        stderr_tail: String,
    },

    #[error("expected sliced output file missing at '{expected}'", expected = expected.display())]
    OutputMissing { expected: PathBuf },

    #[error(transparent)]
    Inspect(#[from] InspectError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Typed error enum for hardened `.3mf` ZIP, XML, JSON, G-code, MD5, and PNG inspection.
#[derive(Debug, Error)]
pub enum InspectError {
    #[error("archive size {actual_bytes} bytes exceeds maximum {max_bytes} bytes")]
    ArchiveTooLarge { actual_bytes: u64, max_bytes: u64 },

    #[error("archive entry count {count} exceeds maximum {max_entries}")]
    TooManyEntries { count: usize, max_entries: usize },

    #[error("unsafe ZIP entry path rejected: '{entry}'")]
    ZipTraversal { entry: String },

    #[error("ZIP symlink entry rejected: '{entry}'")]
    ZipSymlink { entry: String },

    #[error("ZIP bomb / size budget exceeded on entry '{entry}': {detail}")]
    ZipBombExceeded { entry: String, detail: String },

    #[error("XML DOCTYPE/entity declaration forbidden in entry '{entry}'")]
    XmlEntityForbidden { entry: String },

    #[error("malformed metadata in entry '{entry}': {detail}")]
    MalformedMetadata { entry: String, detail: String },

    #[error("invalid PNG thumbnail in entry '{entry}': {detail}")]
    InvalidPng { entry: String, detail: String },

    #[error("MD5 mismatch for '{entry}' (expected {expected}, actual {actual})")]
    Md5Mismatch {
        entry: String,
        expected: String,
        actual: String,
    },

    #[error("ZIP archive error: {0}")]
    Zip(#[from] zip::result::ZipError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Error type for preset validation and per-part `.3mf` model settings.
#[derive(Debug, Error)]
pub enum PlateError {
    #[error("unsafe path '{path}': {reason}", path = path.display())]
    UnsafePath { path: PathBuf, reason: String },

    #[error("file '{path}' exceeds {max_bytes} bytes", path = path.display())]
    FileTooLarge { path: PathBuf, max_bytes: u64 },

    #[error("invalid slicer preset '{path}': {detail}", path = path.display())]
    InvalidPreset { path: PathBuf, detail: String },

    #[error("per-part filament: {detail}")]
    PartFilament { detail: String },

    #[error("'{path}': {source}", path = path.display())]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error(transparent)]
    Slicer(#[from] SlicerError),

    #[error(transparent)]
    SlotMap(#[from] SlotMapError),
}

/// Error type for the pure Vortek / AMS filament slot planner.
#[derive(Debug, Error)]
pub enum SlotMapError {
    #[error("nozzle diameter mismatch: expected {expected_mm} mm, found {found_mm} mm")]
    MixedNozzleDiameter { expected_mm: f32, found_mm: f32 },

    #[error(
        "filament {filament_slot} ({material}) is abrasive; hotend {hotend_index} is not hardened"
    )]
    AbrasiveRequiresHardenedNozzle {
        filament_slot: u32,
        material: String,
        hotend_index: u8,
    },

    #[error(
        "filament {filament_slot} needs {nozzle_temp_c} °C; hotend {hotend_index} max is {max_temp_c} °C"
    )]
    TemperatureExceedsHotendLimit {
        filament_slot: u32,
        nozzle_temp_c: u16,
        hotend_index: u8,
        max_temp_c: u16,
    },

    #[error("filament {filament_slot} tray feeds {feed:?}; hotend {hotend_index} is unreachable")]
    FeedUnavailable {
        filament_slot: u32,
        feed: crate::slicer::vortek::FeedSide,
        hotend_index: u8,
    },

    #[error("no loaded tray matches filament {filament_slot} ({material})")]
    NoMatchingTray {
        filament_slot: u32,
        material: String,
    },

    #[error("no compatible hotend for filament {filament_slot}")]
    NoCompatibleHotend { filament_slot: u32 },

    #[error("invalid plate filament {filament_slot}: {reason}")]
    InvalidPlateFilament { filament_slot: u32, reason: String },

    #[error("invalid toolhead topology: {reason}")]
    InvalidTopology { reason: String },

    #[error("invalid override '{input}': {reason}")]
    InvalidOverride { input: String, reason: String },

    #[error(transparent)]
    InvalidAmsMapping(#[from] crate::core::PrintError),
}
