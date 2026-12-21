// SPDX-License-Identifier: Apache-2.0

//! Apple Silicon `VideoToolbox` piped hardware decoder (`ffmpeg`) supporting both MJPEG
//! snapshot mode and raw RGBA8 frame mode for `ShmRegion`.

use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use tokio::sync::mpsc;

use super::legacy_6000::JPEG_SOI;
use super::sdp::RtspsVideoCodec;
use super::{RtspsDecoderMode, current_timestamp_ms};
use crate::core::{CameraFrame, CameraFrameFormat, PrintError};

const DECODER_PIPE_QUEUE_CAPACITY: usize = 4;
const DECODER_STDOUT_CHUNK_BYTES: usize = 16 * 1024;
const DEFAULT_FFMPEG_BIN: &str = "ffmpeg";

const JPEG_MARKER_PREFIX: u8 = 0xFF;
const JPEG_MARKER_SOI_LO: u8 = 0xD8;
const JPEG_MARKER_EOI_LO: u8 = 0xD9;
const JPEG_MARKER_SOS_LO: u8 = 0xDA;
const JPEG_MARKER_RST0_LO: u8 = 0xD0;
const JPEG_MARKER_RST7_LO: u8 = 0xD7;
const JPEG_MARKER_TEM_LO: u8 = 0x01;

/// Builds the explicit argv array for piping raw Annex-B frames into `ffmpeg -hwaccel videotoolbox`
/// emitting MJPEG frames with ZERO URLs or credentials observable in `ps aux`.
#[must_use]
pub fn build_ffmpeg_videotoolbox_args(codec: RtspsVideoCodec) -> Vec<&'static str> {
    let input_format = match codec {
        RtspsVideoCodec::H264 => "h264",
        RtspsVideoCodec::Hevc => "hevc",
    };
    vec![
        "-hide_banner",
        "-loglevel",
        "error",
        "-hwaccel",
        "videotoolbox",
        "-f",
        input_format,
        "-i",
        "pipe:0",
        "-f",
        "image2pipe",
        "-vcodec",
        "mjpeg",
        "-pix_fmt",
        "yuvj420p",
        "-strict",
        "-1",
        "-q:v",
        "5",
        "pipe:1",
    ]
}

/// Builds the explicit argv array for piping raw Annex-B frames into `ffmpeg -hwaccel videotoolbox`
/// emitting raw RGBA8 frames (`width * height * 4` bytes) for `ShmRegion`.
#[must_use]
pub fn build_ffmpeg_videotoolbox_rgba_args(
    codec: RtspsVideoCodec,
    width: u32,
    height: u32,
) -> Vec<String> {
    let input_format = match codec {
        RtspsVideoCodec::H264 => "h264",
        RtspsVideoCodec::Hevc => "hevc",
    };
    vec![
        "-hide_banner".to_owned(),
        "-loglevel".to_owned(),
        "error".to_owned(),
        "-hwaccel".to_owned(),
        "videotoolbox".to_owned(),
        "-f".to_owned(),
        input_format.to_owned(),
        "-i".to_owned(),
        "pipe:0".to_owned(),
        "-vf".to_owned(),
        format!("scale={width}:{height}"),
        "-f".to_owned(),
        "rawvideo".to_owned(),
        "-pix_fmt".to_owned(),
        "rgba".to_owned(),
        "pipe:1".to_owned(),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JpegScanState {
    SeekingSoi { prev_ff: bool },
    HeadersExpectPrefix,
    HeadersMarkerType,
    SegmentLenHi { is_sos: bool },
    SegmentLenLo { hi: u8, is_sos: bool },
    SegmentBody { remaining: usize, is_sos: bool },
    EntropyScan { prev_ff: bool },
}

#[derive(Debug)]
pub struct JpegStreamExtractor {
    max_frame_bytes: usize,
    state: JpegScanState,
    buffer: Vec<u8>,
}

impl JpegStreamExtractor {
    #[must_use]
    pub fn new(max_frame_bytes: usize) -> Self {
        Self {
            max_frame_bytes,
            state: JpegScanState::SeekingSoi { prev_ff: false },
            buffer: Vec::new(),
        }
    }

    pub fn push_bytes(&mut self, chunk: &[u8]) -> Result<Vec<Vec<u8>>, PrintError> {
        let mut frames = Vec::new();
        for &byte in chunk {
            if let Some(frame) = self.push_byte(byte)? {
                frames.push(frame);
            }
        }
        Ok(frames)
    }

    fn push_byte(&mut self, byte: u8) -> Result<Option<Vec<u8>>, PrintError> {
        match self.state {
            JpegScanState::SeekingSoi { prev_ff } => {
                if prev_ff && byte == JPEG_MARKER_SOI_LO {
                    self.buffer.clear();
                    self.buffer.extend_from_slice(&JPEG_SOI);
                    self.state = JpegScanState::HeadersExpectPrefix;
                } else {
                    self.state = JpegScanState::SeekingSoi {
                        prev_ff: byte == JPEG_MARKER_PREFIX,
                    };
                }
                Ok(None)
            }
            JpegScanState::HeadersExpectPrefix => {
                self.append_bounded_byte(byte)?;
                if byte == JPEG_MARKER_PREFIX {
                    self.state = JpegScanState::HeadersMarkerType;
                } else {
                    self.reset();
                }
                Ok(None)
            }
            JpegScanState::HeadersMarkerType => {
                self.append_bounded_byte(byte)?;
                match byte {
                    JPEG_MARKER_PREFIX => {}
                    JPEG_MARKER_SOI_LO => {
                        self.buffer.clear();
                        self.buffer.extend_from_slice(&JPEG_SOI);
                        self.state = JpegScanState::HeadersExpectPrefix;
                    }
                    JPEG_MARKER_EOI_LO => {
                        let frame = std::mem::take(&mut self.buffer);
                        self.state = JpegScanState::SeekingSoi { prev_ff: false };
                        return Ok(Some(frame));
                    }
                    0x00 | JPEG_MARKER_TEM_LO | JPEG_MARKER_RST0_LO..=JPEG_MARKER_RST7_LO => {
                        self.state = JpegScanState::HeadersExpectPrefix;
                    }
                    JPEG_MARKER_SOS_LO => {
                        self.state = JpegScanState::SegmentLenHi { is_sos: true };
                    }
                    _ => {
                        self.state = JpegScanState::SegmentLenHi { is_sos: false };
                    }
                }
                Ok(None)
            }
            JpegScanState::SegmentLenHi { is_sos } => {
                self.append_bounded_byte(byte)?;
                self.state = JpegScanState::SegmentLenLo { hi: byte, is_sos };
                Ok(None)
            }
            JpegScanState::SegmentLenLo { hi, is_sos } => {
                self.append_bounded_byte(byte)?;
                let seg_len = usize::from(u16::from_be_bytes([hi, byte]));
                if seg_len < 2 {
                    self.reset();
                    return Err(PrintError::ProtocolError(format!(
                        "invalid JPEG segment length {seg_len} (< 2)"
                    )));
                }
                let remaining = seg_len - 2;
                if remaining == 0 {
                    self.state = if is_sos {
                        JpegScanState::EntropyScan { prev_ff: false }
                    } else {
                        JpegScanState::HeadersExpectPrefix
                    };
                } else {
                    self.state = JpegScanState::SegmentBody { remaining, is_sos };
                }
                Ok(None)
            }
            JpegScanState::SegmentBody { remaining, is_sos } => {
                self.append_bounded_byte(byte)?;
                let next_rem = remaining - 1;
                if next_rem == 0 {
                    self.state = if is_sos {
                        JpegScanState::EntropyScan { prev_ff: false }
                    } else {
                        JpegScanState::HeadersExpectPrefix
                    };
                } else {
                    self.state = JpegScanState::SegmentBody {
                        remaining: next_rem,
                        is_sos,
                    };
                }
                Ok(None)
            }
            JpegScanState::EntropyScan { prev_ff } => {
                self.append_bounded_byte(byte)?;
                if prev_ff {
                    match byte {
                        0x00 | JPEG_MARKER_RST0_LO..=JPEG_MARKER_RST7_LO => {
                            self.state = JpegScanState::EntropyScan { prev_ff: false };
                        }
                        JPEG_MARKER_PREFIX => {
                            self.state = JpegScanState::EntropyScan { prev_ff: true };
                        }
                        JPEG_MARKER_EOI_LO => {
                            let frame = std::mem::take(&mut self.buffer);
                            self.state = JpegScanState::SeekingSoi { prev_ff: false };
                            return Ok(Some(frame));
                        }
                        JPEG_MARKER_SOS_LO => {
                            self.state = JpegScanState::SegmentLenHi { is_sos: true };
                        }
                        _ => {
                            self.state = JpegScanState::SegmentLenHi { is_sos: false };
                        }
                    }
                } else {
                    self.state = JpegScanState::EntropyScan {
                        prev_ff: byte == JPEG_MARKER_PREFIX,
                    };
                }
                Ok(None)
            }
        }
    }

    fn append_bounded_byte(&mut self, byte: u8) -> Result<(), PrintError> {
        if self.buffer.len() >= self.max_frame_bytes {
            self.reset();
            return Err(PrintError::ProtocolError(format!(
                "decoded VideoToolbox JPEG frame exceeded max_frame_bytes ({})",
                self.max_frame_bytes
            )));
        }
        self.buffer.push(byte);
        Ok(())
    }

    fn reset(&mut self) {
        self.buffer.clear();
        self.state = JpegScanState::SeekingSoi { prev_ff: false };
    }
}

struct ChildKillGuard {
    child: Child,
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(super) struct PipedVideoToolboxDecoder {
    stdin_tx: mpsc::Sender<Vec<u8>>,
    _child_guard: ChildKillGuard,
}

impl PipedVideoToolboxDecoder {
    pub(super) async fn feed(&self, annex_b_frame: Vec<u8>) -> Result<(), PrintError> {
        self.stdin_tx
            .send(annex_b_frame)
            .await
            .map_err(|_| PrintError::ProtocolError("VideoToolbox decoder stdin closed".to_owned()))
    }
}

pub(super) fn spawn_videotoolbox_decoder(
    mode: &RtspsDecoderMode,
    codec: RtspsVideoCodec,
    max_frame_bytes: usize,
    frame_tx: mpsc::Sender<Result<CameraFrame, PrintError>>,
) -> Result<Option<PipedVideoToolboxDecoder>, PrintError> {
    let (binary_path, args, rgba_dims): (&Path, Vec<String>, Option<(u32, u32)>) = match mode {
        RtspsDecoderMode::RawAnnexB => return Ok(None),
        RtspsDecoderMode::AutoVideoToolbox => (
            Path::new(DEFAULT_FFMPEG_BIN),
            build_ffmpeg_videotoolbox_args(codec)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            None,
        ),
        RtspsDecoderMode::AutoVideoToolboxRgba { width, height } => (
            Path::new(DEFAULT_FFMPEG_BIN),
            build_ffmpeg_videotoolbox_rgba_args(codec, *width, *height),
            Some((*width, *height)),
        ),
        RtspsDecoderMode::CustomBinary(path) => (
            path.as_path(),
            build_ffmpeg_videotoolbox_args(codec)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            None,
        ),
    };

    let spawn_res = Command::new(binary_path)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();

    let mut child = match spawn_res {
        Ok(child) => child,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(PrintError::DecoderMissing(format!(
                "'{}' not found; install it with `brew install ffmpeg` (or put it on \
                 owo-printd's PATH) to decode H2C/H2D/X1 RTSPS cameras",
                binary_path.display()
            )));
        }
        Err(err) => {
            return Err(PrintError::ProtocolError(format!(
                "failed to spawn VideoToolbox ffmpeg decoder: {err}"
            )));
        }
    };

    let Some(mut child_stdin) = child.stdin.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PrintError::ProtocolError(
            "failed to attach stdin pipe to VideoToolbox decoder".to_owned(),
        ));
    };
    let Some(mut child_stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PrintError::ProtocolError(
            "failed to attach stdout pipe to VideoToolbox decoder".to_owned(),
        ));
    };

    let child_guard = ChildKillGuard { child };
    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(DECODER_PIPE_QUEUE_CAPACITY);

    std::thread::Builder::new()
        .name("owo-rtsps-vt-in".to_owned())
        .spawn(move || {
            while let Some(bytes) = stdin_rx.blocking_recv() {
                if child_stdin.write_all(&bytes).is_err() || child_stdin.flush().is_err() {
                    break;
                }
            }
            drop(child_stdin);
        })
        .map_err(|err| {
            PrintError::ProtocolError(format!("failed spawning decoder stdin thread: {err}"))
        })?;

    std::thread::Builder::new()
        .name("owo-rtsps-vt-out".to_owned())
        .spawn(move || {
            if let Some((width, height)) = rgba_dims {
                let frame_len = (width as usize)
                    .saturating_mul(height as usize)
                    .saturating_mul(4);
                loop {
                    let mut frame_buf = vec![0u8; frame_len];
                    match child_stdout.read_exact(&mut frame_buf) {
                        Ok(()) => {
                            let frame = CameraFrame {
                                format: CameraFrameFormat::Rgba,
                                bytes: frame_buf,
                                timestamp_ms: current_timestamp_ms(),
                                width: Some(width),
                                height: Some(height),
                            };
                            if frame_tx.blocking_send(Ok(frame)).is_err() {
                                return;
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => break,
                        Err(err) => {
                            let _ = frame_tx.blocking_send(Err(PrintError::ProtocolError(
                                format!("VideoToolbox RGBA decoder stdout read failed: {err}"),
                            )));
                            return;
                        }
                    }
                }
            } else {
                let mut buf = [0u8; DECODER_STDOUT_CHUNK_BYTES];
                let mut extractor = JpegStreamExtractor::new(max_frame_bytes);

                loop {
                    match child_stdout.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => match extractor.push_bytes(&buf[..n]) {
                            Ok(frames) => {
                                for jpeg_bytes in frames {
                                    let frame = CameraFrame {
                                        format: CameraFrameFormat::Jpeg,
                                        bytes: jpeg_bytes,
                                        timestamp_ms: current_timestamp_ms(),
                                        width: None,
                                        height: None,
                                    };
                                    if frame_tx.blocking_send(Ok(frame)).is_err() {
                                        return;
                                    }
                                }
                            }
                            Err(err) => {
                                let _ = frame_tx.blocking_send(Err(err));
                                return;
                            }
                        },
                        Err(err) => {
                            let _ = frame_tx.blocking_send(Err(PrintError::ProtocolError(
                                format!("VideoToolbox decoder stdout read failed: {err}"),
                            )));
                            return;
                        }
                    }
                }
            }
        })
        .map_err(|err| {
            PrintError::ProtocolError(format!("failed spawning decoder stdout thread: {err}"))
        })?;

    Ok(Some(PipedVideoToolboxDecoder {
        stdin_tx,
        _child_guard: child_guard,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_decoder_binary_is_a_typed_error_with_an_install_hint() {
        let (tx, _rx) = mpsc::channel(1);
        let mode = RtspsDecoderMode::CustomBinary("/nonexistent/owo-print-ffmpeg".into());
        let res = spawn_videotoolbox_decoder(&mode, RtspsVideoCodec::H264, 1024, tx);
        assert!(
            matches!(&res, Err(PrintError::DecoderMissing(msg)) if msg.contains("brew install ffmpeg"))
        );
    }

    #[test]
    fn rgba_ffmpeg_args_use_videotoolbox_and_rawvideo_rgba() {
        let args = build_ffmpeg_videotoolbox_rgba_args(RtspsVideoCodec::H264, 1280, 720);
        assert!(args.contains(&"videotoolbox".to_owned()));
        assert!(args.contains(&"rawvideo".to_owned()));
        assert!(args.contains(&"rgba".to_owned()));
        assert!(args.contains(&"scale=1280:720".to_owned()));
    }
}
