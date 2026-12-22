// SPDX-License-Identifier: Apache-2.0

//! Apple Silicon `VideoToolbox` piped hardware decoder (`ffmpeg`) supporting both MJPEG
//! snapshot mode and raw RGBA8 frame mode for `ShmRegion`.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use tokio::sync::mpsc;

use super::legacy_6000::JPEG_SOI;
use super::sdp::RtspsVideoCodec;
use super::{RtspsDecoderMode, current_timestamp_ms};
use crate::core::{CameraFrame, CameraFrameFormat, PrintError};

const DECODER_PIPE_QUEUE_CAPACITY: usize = 4;
const DECODER_STDOUT_CHUNK_BYTES: usize = 16 * 1024;
const DEFAULT_FFMPEG_BIN: &str = "ffmpeg";

/// Maximum bounded tail of `ffmpeg` stderr retained for unexpected-exit diagnostics (`4 KiB`).
pub const FFMPEG_STDERR_TAIL_MAX_BYTES: usize = 4_096;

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

/// Bounded ring buffer retaining the last `max_bytes` of `ffmpeg` stderr without ever
/// blocking the child process or growing unboundedly in memory.
#[derive(Debug, Clone)]
pub struct StderrTailBuffer {
    max_bytes: usize,
    buf: VecDeque<u8>,
}

impl StderrTailBuffer {
    #[must_use]
    pub fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            buf: VecDeque::with_capacity(max_bytes.min(FFMPEG_STDERR_TAIL_MAX_BYTES)),
        }
    }

    pub fn push_bytes(&mut self, chunk: &[u8]) {
        if self.max_bytes == 0 || chunk.is_empty() {
            return;
        }
        if chunk.len() >= self.max_bytes {
            self.buf.clear();
            let start = chunk.len() - self.max_bytes;
            self.buf.extend(&chunk[start..]);
            return;
        }
        let overflow = self
            .buf
            .len()
            .saturating_add(chunk.len())
            .saturating_sub(self.max_bytes);
        if overflow > 0 {
            self.buf.drain(..overflow);
        }
        self.buf.extend(chunk);
    }

    #[must_use]
    pub fn finish(mut self) -> String {
        let bytes = self.buf.make_contiguous();
        // Drop any leading UTF-8 continuation bytes left behind if truncation split a code point.
        let start = bytes
            .iter()
            .position(|&b| (b & 0xC0) != 0x80)
            .unwrap_or(bytes.len());
        String::from_utf8_lossy(&bytes[start..]).trim().to_owned()
    }

    pub fn drain_reader<R: Read>(mut reader: R, max_bytes: usize) -> String {
        let mut tail = Self::new(max_bytes);
        let mut chunk = [0u8; 1024];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => tail.push_bytes(&chunk[..n]),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        tail.finish()
    }
}

struct ChildKillGuard {
    child: Child,
    stopping: Arc<AtomicBool>,
}

impl Drop for ChildKillGuard {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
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

fn format_unexpected_decoder_exit(context: &str, stderr_tail: &str) -> String {
    if stderr_tail.is_empty() {
        context.to_owned()
    } else {
        format!("{context}; stderr tail: {stderr_tail}")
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
        RtspsDecoderMode::CustomBinaryRgba {
            path,
            width,
            height,
        } => (
            path.as_path(),
            build_ffmpeg_videotoolbox_rgba_args(codec, *width, *height),
            Some((*width, *height)),
        ),
    };

    if let Some((width, height)) = rgba_dims {
        let frame_len = usize::try_from(width)
            .ok()
            .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| {
                PrintError::ProtocolError("RGBA decoder frame size overflows usize".to_owned())
            })?;
        if frame_len == 0 || frame_len > max_frame_bytes {
            return Err(PrintError::ProtocolError(format!(
                "RGBA decoder frame size ({frame_len} B) outside 1..={max_frame_bytes}"
            )));
        }
    }

    let spawn_res = Command::new(binary_path)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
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
    let Some(child_stderr) = child.stderr.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(PrintError::ProtocolError(
            "failed to attach stderr pipe to VideoToolbox decoder".to_owned(),
        ));
    };

    let stopping = Arc::new(AtomicBool::new(false));
    let child_guard = ChildKillGuard {
        child,
        stopping: Arc::clone(&stopping),
    };
    let (stdin_tx, mut stdin_rx) = mpsc::channel::<Vec<u8>>(DECODER_PIPE_QUEUE_CAPACITY);

    let stderr_handle = std::thread::Builder::new()
        .name("owo-rtsps-vt-err".to_owned())
        .spawn(move || StderrTailBuffer::drain_reader(child_stderr, FFMPEG_STDERR_TAIL_MAX_BYTES))
        .map_err(|err| {
            PrintError::ProtocolError(format!("failed spawning decoder stderr thread: {err}"))
        })?;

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
            let exit_reason: String = if let Some((width, height)) = rgba_dims {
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
                        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                            break "VideoToolbox RGBA decoder exited unexpectedly".to_owned();
                        }
                        Err(err) => {
                            break format!("VideoToolbox RGBA decoder stdout read failed: {err}");
                        }
                    }
                }
            } else {
                let mut buf = [0u8; DECODER_STDOUT_CHUNK_BYTES];
                let mut extractor = JpegStreamExtractor::new(max_frame_bytes);

                loop {
                    match child_stdout.read(&mut buf) {
                        Ok(0) => {
                            break "VideoToolbox decoder exited unexpectedly".to_owned();
                        }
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
                            break format!("VideoToolbox decoder stdout read failed: {err}");
                        }
                    }
                }
            };

            if !stopping.load(Ordering::Acquire) && !frame_tx.is_closed() {
                let stderr_tail = stderr_handle.join().unwrap_or_default();
                let msg = format_unexpected_decoder_exit(&exit_reason, &stderr_tail);
                eprintln!("owo-printd: {msg}");
                let _ = frame_tx.blocking_send(Err(PrintError::ProtocolError(msg)));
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

    #[test]
    fn stderr_tail_buffer_retains_bounded_utf8_tail() {
        let mut buf = StderrTailBuffer::new(16);
        buf.push_bytes(b"first line of noise\n");
        buf.push_bytes(b"second line\n");
        buf.push_bytes(b"fatal: codec err");
        assert_eq!(buf.finish(), "fatal: codec err");

        // Multi-byte UTF-8 boundary truncation must never corrupt the tail.
        let mut utf8_buf = StderrTailBuffer::new(4);
        utf8_buf.push_bytes("ééabc".as_bytes()); // 2 + 2 + 3 = 7 bytes; last 4 bytes split second 'é'
        assert_eq!(utf8_buf.finish(), "abc");
    }

    #[tokio::test]
    async fn unexpected_decoder_exit_reports_bounded_stderr_tail() -> Result<(), PrintError> {
        let script_dir = std::env::temp_dir().join(format!(
            "owo-printd-decoder-stderr-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&script_dir);
        std::fs::create_dir_all(&script_dir)?;
        let script = script_dir.join("failing-ffmpeg.sh");
        std::fs::write(
            &script,
            "#!/bin/sh\necho 'simulated videotoolbox init failure' >&2\nexit 1\n",
        )?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700))?;
        }

        let (tx, mut rx) = mpsc::channel(2);
        let mode = RtspsDecoderMode::CustomBinaryRgba {
            path: script,
            width: 4,
            height: 4,
        };
        let _decoder = spawn_videotoolbox_decoder(&mode, RtspsVideoCodec::H264, 1024, tx)?;
        let item = tokio::time::timeout(std::time::Duration::from_secs(3), rx.recv())
            .await
            .map_err(|_| PrintError::ProtocolError("timed out waiting for decoder error".to_owned()))?
            .ok_or_else(|| PrintError::ProtocolError("decoder channel closed without error".to_owned()))?;
        let Err(PrintError::ProtocolError(msg)) = item else {
            return Err(PrintError::ProtocolError(
                "expected ProtocolError with stderr tail".to_owned(),
            ));
        };
        assert!(
            msg.contains("simulated videotoolbox init failure"),
            "missing stderr tail in error: {msg}"
        );

        let _ = std::fs::remove_dir_all(&script_dir);
        Ok(())
    }
}
