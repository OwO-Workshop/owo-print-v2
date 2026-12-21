// SPDX-License-Identifier: Apache-2.0

//! Async `PrinterBackend` trait boundary for LAN-only 3D printer protocol adapters.

use std::fs::File;

use async_trait::async_trait;
use tokio::sync::{mpsc, watch};

use crate::core::domain::{
    CameraFrame, PrinterCommand, PrinterTelemetry, UploadTarget, UploadedProjectFile,
};
use crate::core::error::PrintError;

/// Thread-safe byte-progress callback `(bytes_sent, total_bytes)` for 3MF uploads.
pub type ProgressCallback = Box<dyn Fn(u64, u64) + Send + Sync>;

/// Bounded async channel delivering local bed camera frames.
pub type CameraFrameStream = mpsc::Receiver<Result<CameraFrame, PrintError>>;

/// Protocol-agnostic async interface to a local LAN 3D printer.
#[async_trait]
pub trait PrinterBackend: Send + Sync {
    /// Establishes the local LAN connection (after passing `LanGuard`).
    async fn connect(&self) -> Result<(), PrintError>;

    /// Cleanly tears down the local LAN connection.
    async fn disconnect(&self) -> Result<(), PrintError>;

    /// Returns a watch receiver yielding the latest normalized telemetry snapshot.
    fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>>;

    /// Dispatches a typed command to the printer.
    async fn send_command(&self, cmd: PrinterCommand) -> Result<(), PrintError>;

    /// Uploads an open `.gcode.3mf` handle to the printer with byte progress reporting.
    async fn upload_3mf(
        &self,
        file: File,
        target: UploadTarget,
        plate_index: u32,
        on_progress: ProgressCallback,
    ) -> Result<UploadedProjectFile, PrintError>;

    /// Starts streaming local camera frames over a bounded channel.
    async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError>;

    /// Names of printable `.3mf` / `.gcode.3mf` files on printer storage, sorted.
    async fn list_files(&self) -> Result<Vec<String>, PrintError> {
        Err(PrintError::ProtocolError(
            "this printer backend cannot list files".to_owned(),
        ))
    }
}
