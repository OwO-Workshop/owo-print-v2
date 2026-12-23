// SPDX-License-Identifier: Apache-2.0

//! LAN-only Bambu Lab local bed camera streamers:
//! - H2C / H2D / X1 RTSPS (`:322`) TCP-interleaved TLS demuxer + Apple Silicon VideoToolbox decode
//!   (both JPEG snapshot mode and raw RGBA8 frame mode for `ShmRegion`)
//! - P1 / A1 fallback custom `:6000` 80-byte auth + 16-byte-header JPEG-over-TLS framing.

mod auth;
mod decoder;
pub mod legacy_6000;
mod rtp;
pub mod rtsps;
mod sdp;

use std::fmt;
use std::path::{Component, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use decoder::{FFMPEG_STDERR_TAIL_MAX_BYTES, StderrTailBuffer};
pub use legacy_6000::{
    JPEG_EOI, JPEG_SOI, LEGACY_AUTH_COMMAND, LEGACY_AUTH_MAGIC, LEGACY_AUTH_PACKET_LEN,
    LEGACY_FRAME_HEADER_LEN, LegacyAuthPacket, LegacyFrameHeader, MIN_JPEG_BYTES,
    build_legacy_auth_packet, parse_legacy_frame_header, read_legacy_frame, validate_jpeg_frame,
};
pub use rtsps::{
    DEFAULT_RTSP_KEEPALIVE_SECS, H264RtpDepacketizer, HevcRtpDepacketizer, JpegStreamExtractor,
    RTSPS_STREAM_PATH, RtspSessionInfo, RtspsSdpInfo, RtspsVideoCodec,
    build_ffmpeg_videotoolbox_args, build_ffmpeg_videotoolbox_rgba_args,
    format_rtsp_session_request, keepalive_interval, parse_rtsp_session_header,
    parse_sdp_video_track,
};

use crate::bambu::tls::{PinnedLanCertVerifier, parse_sha256_hex};
use crate::bambu::transport::load_access_code;
use crate::core::{
    CameraFrameStream, CameraProtocol, CredentialStore, LanGuard, LanIp, LanSocketAddr, PrintError,
    PrinterModel, validate_printer_serial,
};
use crate::shm_camera::ShmCameraWriter;

pub const BAMBU_RTSPS_PORT: u16 = 322;
pub const BAMBU_LEGACY_CAMERA_PORT: u16 = 6000;
pub const BAMBU_CAMERA_USERNAME: &str = "bblp";
pub const MAX_FRAME_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_SHM_CAMERA_WIDTH: u32 = 1280;
pub const DEFAULT_SHM_CAMERA_HEIGHT: u32 = 720;
pub const DEFAULT_CAMERA_CHANNEL_CAPACITY: usize = 4;
const MAX_CAMERA_CHANNEL_CAPACITY: usize = 32;
const CAMERA_IO_TIMEOUT_SECS: u64 = 10;
const CAMERA_STREAM_READ_TIMEOUT_SECS: u64 = 15;
pub(crate) const CAMERA_SHUTDOWN_TIMEOUT_SECS: u64 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ResolvedCameraProtocol {
    Rtsps322,
    LegacyJpeg6000,
}

impl ResolvedCameraProtocol {
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Rtsps322 => BAMBU_RTSPS_PORT,
            Self::LegacyJpeg6000 => BAMBU_LEGACY_CAMERA_PORT,
        }
    }
}

#[must_use]
pub const fn resolve_camera_protocol(
    model: &PrinterModel,
    mode: CameraProtocol,
) -> ResolvedCameraProtocol {
    match mode {
        CameraProtocol::Rtsps322 => ResolvedCameraProtocol::Rtsps322,
        CameraProtocol::LegacyJpeg6000 => ResolvedCameraProtocol::LegacyJpeg6000,
        CameraProtocol::Auto => match model {
            PrinterModel::P1S | PrinterModel::P1P | PrinterModel::A1 | PrinterModel::A1Mini => {
                ResolvedCameraProtocol::LegacyJpeg6000
            }
            PrinterModel::H2C
            | PrinterModel::H2D
            | PrinterModel::X1C
            | PrinterModel::X1E
            | PrinterModel::Unknown(_) => ResolvedCameraProtocol::Rtsps322,
        },
    }
}

/// Video decoding mode for H2C/H2D/X1 RTSPS (`:322`) streams on Apple Silicon.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum RtspsDecoderMode {
    /// Pipe demuxed Annex-B NALUs into `ffmpeg -hwaccel videotoolbox` to emit JPEG `CameraFrame`s.
    #[default]
    AutoVideoToolbox,
    /// Pipe demuxed Annex-B NALUs into `ffmpeg -hwaccel videotoolbox` to emit fixed-size raw RGBA8
    /// `CameraFrame`s (`width * height * 4` bytes) suitable for zero-copy `ShmRegion` publishing.
    AutoVideoToolboxRgba { width: u32, height: u32 },
    /// Emit demuxed H.264 Annex-B NALUs directly without spawning a decoder process.
    RawAnnexB,
    /// Pipe demuxed Annex-B NALUs into an explicit local decoder binary path (JPEG output).
    CustomBinary(PathBuf),
}

#[derive(Debug, Clone)]
pub struct BambuCameraConfig {
    pub addr: LanSocketAddr,
    pub serial: String,
    pub model: PrinterModel,
    pub camera_mode: CameraProtocol,
    pub tls_cert_sha256: Option<String>,
    pub max_frame_bytes: usize,
    pub channel_capacity: usize,
    pub io_timeout: Duration,
    pub stream_read_timeout: Duration,
    pub decoder_mode: RtspsDecoderMode,
}

impl BambuCameraConfig {
    pub fn new(
        addr: LanSocketAddr,
        serial: impl Into<String>,
        model: PrinterModel,
        camera_mode: CameraProtocol,
        tls_cert_sha256: Option<String>,
    ) -> Result<Self, PrintError> {
        let cfg = Self {
            addr,
            serial: serial.into(),
            model,
            camera_mode,
            tls_cert_sha256,
            max_frame_bytes: MAX_FRAME_BYTES,
            channel_capacity: DEFAULT_CAMERA_CHANNEL_CAPACITY,
            io_timeout: Duration::from_secs(CAMERA_IO_TIMEOUT_SECS),
            stream_read_timeout: Duration::from_secs(CAMERA_STREAM_READ_TIMEOUT_SECS),
            decoder_mode: RtspsDecoderMode::AutoVideoToolbox,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn for_printer(
        lan_ip: LanIp,
        serial: impl Into<String>,
        model: PrinterModel,
        camera_mode: CameraProtocol,
        tls_cert_sha256: Option<String>,
    ) -> Result<Self, PrintError> {
        let port = resolve_camera_protocol(&model, camera_mode).default_port();
        let addr = LanGuard::strict().socket_addr(lan_ip, port)?;
        Self::new(addr, serial, model, camera_mode, tls_cert_sha256)
    }

    #[must_use]
    pub const fn resolved_protocol(&self) -> ResolvedCameraProtocol {
        resolve_camera_protocol(&self.model, self.camera_mode)
    }

    pub fn validate(&self) -> Result<(), PrintError> {
        validate_printer_serial(&self.serial)?;
        if let Some(ref pin) = self.tls_cert_sha256 {
            let _ = parse_sha256_hex(pin)?;
        }
        if self.max_frame_bytes < MIN_JPEG_BYTES || self.max_frame_bytes > MAX_FRAME_BYTES {
            return Err(PrintError::ConfigError(format!(
                "camera max_frame_bytes must be {MIN_JPEG_BYTES}..={MAX_FRAME_BYTES} (got {})",
                self.max_frame_bytes
            )));
        }
        if self.channel_capacity == 0 || self.channel_capacity > MAX_CAMERA_CHANNEL_CAPACITY {
            return Err(PrintError::ConfigError(format!(
                "camera channel_capacity must be 1..={MAX_CAMERA_CHANNEL_CAPACITY} (got {})",
                self.channel_capacity
            )));
        }
        if self.io_timeout.is_zero() {
            return Err(PrintError::ConfigError(
                "camera io_timeout must be non-zero".to_owned(),
            ));
        }
        if self.stream_read_timeout.is_zero() {
            return Err(PrintError::ConfigError(
                "camera stream_read_timeout must be non-zero".to_owned(),
            ));
        }
        match self.decoder_mode {
            RtspsDecoderMode::CustomBinary(ref path) => {
                validate_custom_decoder_path(path)?;
            }
            RtspsDecoderMode::AutoVideoToolboxRgba { width, height } => {
                let _ = checked_rgba_frame_len(width, height, self.max_frame_bytes)?;
            }
            RtspsDecoderMode::AutoVideoToolbox | RtspsDecoderMode::RawAnnexB => {}
        }
        Ok(())
    }
}

fn validate_custom_decoder_path(path: &std::path::Path) -> Result<(), PrintError> {
    if path.as_os_str().is_empty() {
        return Err(PrintError::ConfigError(
            "camera decoder CustomBinary path must not be empty".to_owned(),
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(PrintError::ConfigError(
            "camera decoder CustomBinary path must not contain parent traversal ('..')".to_owned(),
        ));
    }
    Ok(())
}

pub(super) fn checked_rgba_frame_len(
    width: u32,
    height: u32,
    max_frame_bytes: usize,
) -> Result<usize, PrintError> {
    if width == 0 || height == 0 {
        return Err(PrintError::ConfigError(
            "camera RGBA decoder dimensions must be non-zero".to_owned(),
        ));
    }
    let frame_bytes = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| {
            PrintError::ConfigError("camera RGBA frame size overflows usize".to_owned())
        })?;
    if frame_bytes > max_frame_bytes {
        return Err(PrintError::ConfigError(format!(
            "camera RGBA frame size ({frame_bytes} bytes) exceeds max_frame_bytes ({max_frame_bytes})"
        )));
    }
    Ok(frame_bytes)
}

pub struct BambuCameraStreamer {
    config: BambuCameraConfig,
    credentials: Arc<dyn CredentialStore>,
    last_captured_fingerprint: Mutex<Option<String>>,
}

impl fmt::Debug for BambuCameraStreamer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BambuCameraStreamer")
            .field("addr", &self.config.addr)
            .field("serial", &self.config.serial)
            .field("model", &self.config.model)
            .field("protocol", &self.resolved_protocol())
            .finish_non_exhaustive()
    }
}

impl BambuCameraStreamer {
    pub fn new(
        config: BambuCameraConfig,
        credentials: Arc<dyn CredentialStore>,
    ) -> Result<Self, PrintError> {
        config.validate()?;
        Ok(Self {
            config,
            credentials,
            last_captured_fingerprint: Mutex::new(None),
        })
    }

    #[must_use]
    pub const fn config(&self) -> &BambuCameraConfig {
        &self.config
    }

    #[must_use]
    pub const fn resolved_protocol(&self) -> ResolvedCameraProtocol {
        self.config.resolved_protocol()
    }

    #[must_use]
    pub fn captured_tls_fingerprint(&self) -> Option<String> {
        self.last_captured_fingerprint
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub async fn start_stream(&self) -> Result<CameraFrameStream, PrintError> {
        self.start_stream_with_shm(None).await
    }

    /// Starts streaming local camera frames, writing decoded RGBA8 frames directly into
    /// `writer` (reusing a single frame buffer) when RTSPS VideoToolbox RGBA mode is active.
    pub async fn start_stream_to_shm(
        &self,
        writer: Arc<ShmCameraWriter>,
    ) -> Result<CameraFrameStream, PrintError> {
        self.start_stream_with_shm(Some(writer)).await
    }

    async fn start_stream_with_shm(
        &self,
        shm_sink: Option<Arc<ShmCameraWriter>>,
    ) -> Result<CameraFrameStream, PrintError> {
        let access_code = load_access_code(self.credentials.as_ref(), &self.config.serial)?;

        let effective_pin = self
            .config
            .tls_cert_sha256
            .clone()
            .or_else(|| self.captured_tls_fingerprint());
        let verifier = Arc::new(PinnedLanCertVerifier::from_optional_pin(
            effective_pin.as_deref(),
        )?);

        let stream = match self.resolved_protocol() {
            ResolvedCameraProtocol::LegacyJpeg6000 => {
                legacy_6000::start_legacy_6000_stream(
                    &self.config,
                    access_code,
                    Arc::clone(&verifier),
                )
                .await?
            }
            ResolvedCameraProtocol::Rtsps322 => {
                rtsps::start_rtsps_stream(
                    &self.config,
                    access_code,
                    Arc::clone(&verifier),
                    shm_sink,
                )
                .await?
            }
        };

        if let Some(fp) = verifier.captured_fingerprint_hex() {
            let mut guard = self
                .last_captured_fingerprint
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *guard = Some(fp);
        }

        Ok(stream)
    }
}

pub(crate) fn current_timestamp_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}
