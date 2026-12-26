// SPDX-License-Identifier: Apache-2.0

//! H2C / H2D / X1 local RTSPS (`:322`) TCP-interleaved TLS session, handshake, and framing.

use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior, interval_at, sleep_until, timeout};
use tokio_rustls::TlsConnector;
use zeroize::Zeroizing;

use super::auth::RtspAuthState;
use super::decoder::spawn_videotoolbox_decoder;
use super::rtp::VideoDepacketizer;
use super::{
    BAMBU_CAMERA_USERNAME, BambuCameraConfig, CAMERA_SHUTDOWN_TIMEOUT_SECS, current_timestamp_ms,
};
use crate::bambu::tls::{PinnedLanCertVerifier, build_lan_tls_config};
use crate::bambu::transport::{map_handshake_error, read_bounded_utf8_line};
use crate::core::{
    AccessCode, CameraFrame, CameraFrameFormat, CameraFrameStream, PrintError,
    local_network_denied_message_for_io,
};
use crate::shm_camera::ShmCameraWriter;

pub use super::decoder::{
    JpegStreamExtractor, build_ffmpeg_videotoolbox_args, build_ffmpeg_videotoolbox_rgba_args,
};
pub use super::rtp::{H264RtpDepacketizer, HevcRtpDepacketizer};
pub use super::sdp::{RtspsSdpInfo, RtspsVideoCodec, parse_sdp_video_track};

pub const RTSPS_STREAM_PATH: &str = "/streaming/live/1";
pub const DEFAULT_RTSP_KEEPALIVE_SECS: u64 = 25;
const MIN_RTSP_KEEPALIVE_SECS: u64 = 1;
const MAX_RTSP_TIMEOUT_SECS: u64 = 3_600;
const POST_HANDSHAKE_INITIAL_CSEQ: u32 = 10;
const RTSP_STATUS_OK: u16 = 200;
pub(super) const RTSP_STATUS_UNAUTHORIZED: u16 = 401;
const RTSP_MAX_LINE_BYTES: usize = 4096;
const RTSP_MAX_HEADER_LINES: usize = 64;
const RTSP_MAX_BODY_BYTES: usize = 64 * 1024;
const RTSP_MAX_SKIPPED_TEXT_LINES: usize = 64;
const RTSP_MAX_PRE_RESPONSE_INTERLEAVED_FRAMES: usize = 64;
const RTSP_MAX_PRE_RESPONSE_CRLF_BYTES: usize = 64;
const DEFAULT_RTP_INTERLEAVED_CHANNEL: u8 = 0;

/// Parsed RTSP `Session` header (`Session: <id>;timeout=<secs>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspSessionInfo {
    pub session_id: String,
    pub timeout_secs: Option<u64>,
}

/// Parses an RTSP `Session` response header into a validated `session_id` and optional
/// `timeout` duration (in seconds, clamped to `1..=3600`).
pub fn parse_rtsp_session_header(raw: &str) -> Result<RtspSessionInfo, PrintError> {
    let mut parts = raw.split(';');
    let session_id = parts
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            PrintError::ProtocolError("RTSPS SETUP response missing Session header".to_owned())
        })?
        .to_owned();

    if session_id
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(PrintError::ProtocolError(
            "RTSPS SETUP Session header contains invalid control or whitespace characters"
                .to_owned(),
        ));
    }

    let mut timeout_secs: Option<u64> = None;
    for param in parts {
        if let Some((key, val)) = param.split_once('=')
            && key.trim().eq_ignore_ascii_case("timeout")
            && let Ok(secs) = val.trim().parse::<u64>()
            && secs >= 1
        {
            timeout_secs = Some(secs.min(MAX_RTSP_TIMEOUT_SECS));
        }
    }

    Ok(RtspSessionInfo {
        session_id,
        timeout_secs,
    })
}

/// Computes the periodic RTSP keep-alive interval: half the server's advertised `timeout`
/// (minimum 1s), or `DEFAULT_RTSP_KEEPALIVE_SECS` (25s) when omitted.
#[must_use]
pub fn keepalive_interval(timeout_secs: Option<u64>) -> Duration {
    match timeout_secs {
        Some(secs) => {
            let clamped = secs.min(MAX_RTSP_TIMEOUT_SECS);
            Duration::from_secs((clamped / 2).max(MIN_RTSP_KEEPALIVE_SECS))
        }
        None => Duration::from_secs(DEFAULT_RTSP_KEEPALIVE_SECS),
    }
}

/// Formats a post-`PLAY` RTSP session control request (`OPTIONS`, `GET_PARAMETER`, or `TEARDOWN`).
#[must_use]
pub fn format_rtsp_session_request(
    method: &str,
    uri: &str,
    cseq: u32,
    session_id: &str,
) -> String {
    format!(
        "{method} {uri} RTSP/1.0\r\nCSeq: {cseq}\r\nUser-Agent: owo-print\r\nSession: {session_id}\r\n\r\n"
    )
}

async fn write_rtsp_session_request<W: AsyncWrite + Unpin>(
    writer: &mut W,
    method: &str,
    uri: &str,
    cseq: u32,
    session_id: &str,
    io_timeout: Duration,
) -> Result<(), PrintError> {
    let req = format_rtsp_session_request(method, uri, cseq, session_id);
    timeout(io_timeout, async {
        writer.write_all(req.as_bytes()).await?;
        writer.flush().await
    })
    .await
    .map_err(|_| PrintError::ProtocolError(format!("RTSPS {method} write timed out")))?
    .map_err(|err| PrintError::ProtocolError(format!("RTSPS {method} write failed: {err}")))
}

pub(crate) async fn start_rtsps_stream(
    config: &BambuCameraConfig,
    access_code: AccessCode,
    verifier: Arc<PinnedLanCertVerifier>,
    shm_sink: Option<Arc<ShmCameraWriter>>,
) -> Result<CameraFrameStream, PrintError> {
    let tcp = match timeout(
        config.io_timeout,
        TcpStream::connect(config.addr.to_socket_addr()),
    )
    .await
    {
        Ok(Ok(stream)) => stream,
        Ok(Err(err)) if err.kind() == io::ErrorKind::ConnectionRefused => {
            return Err(PrintError::LanLiveviewDisabled(
                "RTSPS camera connection refused on printer; enable Settings > Network > LAN Only Liveview on the printer touchscreen"
                    .to_owned(),
            ));
        }
        Ok(Err(err)) => {
            if let Some(msg) = local_network_denied_message_for_io(&err, &config.addr.to_string()) {
                return Err(PrintError::LocalNetworkDenied(msg));
            }
            return Err(PrintError::ProtocolError(format!(
                "RTSPS TCP connect failed: {err}"
            )));
        }
        Err(_) => {
            return Err(PrintError::ProtocolError(format!(
                "timed out connecting to RTSPS camera port {}",
                config.addr
            )));
        }
    };

    let tls_config = build_lan_tls_config(Arc::clone(&verifier))?;
    let connector = TlsConnector::from(tls_config);
    let server_name = ServerName::IpAddress(IpAddr::V4(config.addr.ip().addr()).into());

    let tls = timeout(config.io_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| PrintError::ProtocolError("RTSPS TLS handshake timed out".to_owned()))?
        .map_err(|err| map_handshake_error("RTSPS TLS handshake failed", &err))?;

    let mut reader = BufReader::new(tls);

    let stream_url = format!(
        "rtsps://{}:{}{RTSPS_STREAM_PATH}",
        config.addr.ip(),
        config.addr.port()
    );
    let handshake_res =
        perform_rtsp_handshake(&mut reader, &stream_url, &access_code, config.io_timeout).await;
    drop(access_code);

    let (sdp_info, rtp_channel, session_info) = handshake_res?;

    let (tx, rx) = mpsc::channel(config.channel_capacity);
    let max_frame_bytes = config.max_frame_bytes;
    let decoder_mode = config.decoder_mode.clone();
    let io_timeout = config.io_timeout;
    let stream_read_timeout = config.stream_read_timeout;
    let keepalive_period = keepalive_interval(session_info.timeout_secs);

    let maybe_decoder = spawn_videotoolbox_decoder(
        &decoder_mode,
        sdp_info.codec,
        max_frame_bytes,
        tx.clone(),
        shm_sink,
    )?;

    if sdp_info.codec == RtspsVideoCodec::Hevc && maybe_decoder.is_none() {
        return Err(PrintError::ProtocolError(
            "HEVC RTSPS stream requires Apple Silicon VideoToolbox ffmpeg decoder (raw HEVC frame format is unsupported)"
                .to_owned(),
        ));
    }

    tokio::spawn(async move {
        let mut depacketizer =
            VideoDepacketizer::new(sdp_info.codec, max_frame_bytes, sdp_info.sprop_nalus);
        let decoder = maybe_decoder;
        let mut packet_reader = InterleavedPacketReader::new();
        let mut keepalive_timer =
            interval_at(Instant::now() + keepalive_period, keepalive_period);
        keepalive_timer.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut stall_deadline = Instant::now() + stream_read_timeout;
        let mut cseq = POST_HANDSHAKE_INITIAL_CSEQ;

        'stream: loop {
            let next_packet = tokio::select! {
                biased;
                () = tx.closed() => break 'stream,
                () = sleep_until(stall_deadline) => {
                    let _ = tx.send(Err(PrintError::ProtocolError(format!(
                        "RTSPS camera stream stalled (no packet received for {}ms)",
                        stream_read_timeout.as_millis()
                    )))).await;
                    break 'stream;
                }
                _ = keepalive_timer.tick() => {
                    cseq = cseq.saturating_add(1);
                    if let Err(err) = write_rtsp_session_request(
                        reader.get_mut(),
                        "OPTIONS",
                        &stream_url,
                        cseq,
                        &session_info.session_id,
                        io_timeout,
                    )
                    .await
                    {
                        let _ = tx.send(Err(err)).await;
                        break 'stream;
                    }
                    continue 'stream;
                }
                res = packet_reader.next_packet(&mut reader) => res,
            };

            let (channel, payload) = match next_packet {
                Ok(Some(pkt)) => {
                    stall_deadline = Instant::now() + stream_read_timeout;
                    pkt
                }
                Ok(None) => break 'stream,
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    break 'stream;
                }
            };

            if channel != rtp_channel {
                continue;
            }

            let access_units = match depacketizer.push_rtp_packet(&payload) {
                Ok(units) => units,
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    break 'stream;
                }
            };

            for access_unit in access_units {
                if let Some(ref dec) = decoder {
                    let feed_res = tokio::select! {
                        biased;
                        () = tx.closed() => break 'stream,
                        res = dec.feed(access_unit) => res,
                    };
                    if feed_res.is_err() {
                        break 'stream;
                    }
                } else {
                    let frame = CameraFrame {
                        format: CameraFrameFormat::H264AnnexB,
                        bytes: access_unit,
                        timestamp_ms: current_timestamp_ms(),
                        width: None,
                        height: None,
                    };
                    if tx.send(Ok(frame)).await.is_err() {
                        break 'stream;
                    }
                }
            }
        }

        if let Some(dec) = decoder {
            let _ = tokio::task::spawn_blocking(move || drop(dec)).await;
        }
        cseq = cseq.saturating_add(1);
        let _ = write_rtsp_session_request(
            reader.get_mut(),
            "TEARDOWN",
            &stream_url,
            cseq,
            &session_info.session_id,
            Duration::from_secs(CAMERA_SHUTDOWN_TIMEOUT_SECS),
        )
        .await;
        let _ = timeout(
            Duration::from_secs(CAMERA_SHUTDOWN_TIMEOUT_SECS),
            reader.get_mut().shutdown(),
        )
        .await;
    });

    Ok(rx)
}

async fn perform_rtsp_handshake(
    reader: &mut BufReader<tokio_rustls::client::TlsStream<TcpStream>>,
    stream_url: &str,
    access_code: &AccessCode,
    io_timeout: Duration,
) -> Result<(RtspsSdpInfo, u8, RtspSessionInfo), PrintError> {
    let mut auth = RtspAuthState::new(BAMBU_CAMERA_USERNAME, access_code);

    let options_resp = auth
        .send_request(reader, "OPTIONS", stream_url, &[], io_timeout)
        .await?;
    expect_rtsp_ok(&options_resp, "OPTIONS")?;

    let describe_resp = auth
        .send_request(
            reader,
            "DESCRIBE",
            stream_url,
            &[("Accept", "application/sdp")],
            io_timeout,
        )
        .await?;
    expect_rtsp_ok(&describe_resp, "DESCRIBE")?;
    let sdp_text = String::from_utf8(describe_resp.body).map_err(|_| {
        PrintError::ProtocolError("RTSPS DESCRIBE returned non-UTF-8 SDP payload".to_owned())
    })?;
    let sdp_info = parse_sdp_video_track(&sdp_text, stream_url)?;

    let setup_resp = auth
        .send_request(
            reader,
            "SETUP",
            &sdp_info.control_uri,
            &[("Transport", "RTP/AVP/TCP;unicast;interleaved=0-1")],
            io_timeout,
        )
        .await?;
    expect_rtsp_ok(&setup_resp, "SETUP")?;

    let raw_session = setup_resp.header("session").ok_or_else(|| {
        PrintError::ProtocolError("RTSPS SETUP response missing Session header".to_owned())
    })?;
    let session_info = parse_rtsp_session_header(raw_session)?;

    let rtp_channel = setup_resp
        .header("transport")
        .and_then(parse_interleaved_rtp_channel)
        .unwrap_or(DEFAULT_RTP_INTERLEAVED_CHANNEL);

    let play_resp = auth
        .send_request(
            reader,
            "PLAY",
            stream_url,
            &[("Session", &session_info.session_id), ("Range", "npt=0.000-")],
            io_timeout,
        )
        .await?;
    expect_rtsp_ok(&play_resp, "PLAY")?;

    Ok((sdp_info, rtp_channel, session_info))
}

pub(super) struct RtspResponse {
    pub(super) status_code: u16,
    pub(super) reason: String,
    pub(super) headers: Vec<(String, String)>,
    pub(super) body: Vec<u8>,
}

impl RtspResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub(super) async fn send_rtsp_request(
    reader: &mut BufReader<tokio_rustls::client::TlsStream<TcpStream>>,
    method: &str,
    uri: &str,
    cseq: u32,
    auth_header: &Zeroizing<String>,
    extra_headers: &[(&str, &str)],
    io_timeout: Duration,
) -> Result<RtspResponse, PrintError> {
    let head = format!("{method} {uri} RTSP/1.0\r\nCSeq: {cseq}\r\nUser-Agent: owo-print\r\n");
    let extra_bytes: usize = extra_headers
        .iter()
        .map(|(k, v)| k.len() + 2 + v.len() + 2)
        .sum();
    let exact_len = head.len() + b"Authorization: ".len() + auth_header.len() + 2 + extra_bytes + 2;

    let mut req = Zeroizing::new(Vec::with_capacity(exact_len));
    req.extend_from_slice(head.as_bytes());
    req.extend_from_slice(b"Authorization: ");
    req.extend_from_slice(auth_header.as_bytes());
    req.extend_from_slice(b"\r\n");
    for (k, v) in extra_headers {
        req.extend_from_slice(k.as_bytes());
        req.extend_from_slice(b": ");
        req.extend_from_slice(v.as_bytes());
        req.extend_from_slice(b"\r\n");
    }
    req.extend_from_slice(b"\r\n");

    let write_res = timeout(io_timeout, async {
        reader.get_mut().write_all(&req).await?;
        reader.get_mut().flush().await
    })
    .await;
    drop(req);

    write_res
        .map_err(|_| PrintError::ProtocolError(format!("RTSPS {method} write timed out")))?
        .map_err(|err| PrintError::ProtocolError(format!("RTSPS {method} write failed: {err}")))?;

    read_rtsp_response(reader, io_timeout).await
}

/// Skips RFC 2326 §10.12 TCP-interleaved `$` binary frames (such as LIVE555 RTCP packets emitted
/// before `PLAY`'s `RTSP/1.0 200 OK`) and bounded leading `\r`/`\n` bytes before reading an RTSP
/// control status line.
async fn skip_pre_response_interleaved_frames<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<(), PrintError> {
    timeout(io_timeout, async {
        let mut skipped_frames = 0usize;
        let mut skipped_crlf_bytes = 0usize;

        loop {
            let buf = reader.fill_buf().await.map_err(|err| {
                PrintError::ProtocolError(format!("RTSPS control read failed: {err}"))
            })?;
            if buf.is_empty() {
                return Err(PrintError::ProtocolError(
                    "RTSPS connection closed unexpectedly".to_owned(),
                ));
            }

            let first = buf[0];
            if first == b'$' {
                if skipped_frames >= RTSP_MAX_PRE_RESPONSE_INTERLEAVED_FRAMES {
                    return Err(PrintError::ProtocolError(format!(
                        "RTSPS server exceeded maximum pre-response interleaved frames ({RTSP_MAX_PRE_RESPONSE_INTERLEAVED_FRAMES})"
                    )));
                }
                let mut header = [0u8; 4];
                reader.read_exact(&mut header).await.map_err(|err| {
                    PrintError::ProtocolError(format!(
                        "truncated RTSPS pre-response interleaved header: {err}"
                    ))
                })?;
                let mut remaining = usize::from(u16::from_be_bytes([header[2], header[3]]));
                while remaining > 0 {
                    let chunk = reader.fill_buf().await.map_err(|err| {
                        PrintError::ProtocolError(format!(
                            "truncated RTSPS pre-response interleaved payload: {err}"
                        ))
                    })?;
                    if chunk.is_empty() {
                        return Err(PrintError::ProtocolError(
                            "truncated RTSPS pre-response interleaved payload: unexpected EOF"
                                .to_owned(),
                        ));
                    }
                    let take = chunk.len().min(remaining);
                    reader.consume(take);
                    remaining -= take;
                }
                skipped_frames += 1;
            } else if matches!(first, b'\r' | b'\n') {
                let crlf_len = buf
                    .iter()
                    .take_while(|&&b| matches!(b, b'\r' | b'\n'))
                    .count();
                let allowed = RTSP_MAX_PRE_RESPONSE_CRLF_BYTES.saturating_sub(skipped_crlf_bytes);
                if allowed == 0 {
                    return Err(PrintError::ProtocolError(format!(
                        "RTSPS server exceeded maximum pre-response blank bytes ({RTSP_MAX_PRE_RESPONSE_CRLF_BYTES})"
                    )));
                }
                let to_consume = crlf_len.min(allowed);
                reader.consume(to_consume);
                skipped_crlf_bytes += to_consume;
            } else {
                return Ok(());
            }
        }
    })
    .await
    .map_err(|_| PrintError::ProtocolError("RTSPS control read timed out".to_owned()))?
}

async fn read_rtsp_response<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    io_timeout: Duration,
) -> Result<RtspResponse, PrintError> {
    skip_pre_response_interleaved_frames(reader, io_timeout).await?;
    let status_line =
        read_bounded_utf8_line(reader, RTSP_MAX_LINE_BYTES, io_timeout, "RTSPS").await?;
    let trimmed_status = status_line.trim_end_matches(['\r', '\n']);
    let mut status_parts = trimmed_status.splitn(3, ' ');
    let version = status_parts.next().unwrap_or("");
    if !version.starts_with("RTSP/") {
        return Err(PrintError::ProtocolError(format!(
            "invalid RTSPS status line: {trimmed_status}"
        )));
    }
    let status_code = status_parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            PrintError::ProtocolError(format!(
                "invalid RTSPS status code in line: {trimmed_status}"
            ))
        })?;
    let reason = status_parts.next().unwrap_or("").to_owned();

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut saw_header_end = false;

    for _ in 0..RTSP_MAX_HEADER_LINES {
        let line = read_bounded_utf8_line(reader, RTSP_MAX_LINE_BYTES, io_timeout, "RTSPS").await?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            saw_header_end = true;
            break;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let k = name.trim().to_owned();
            let v = val.trim().to_owned();
            if k.eq_ignore_ascii_case("content-length") {
                let parsed_len = v.parse::<usize>().map_err(|_| {
                    PrintError::ProtocolError(format!("invalid RTSPS Content-Length: '{v}'"))
                })?;
                if parsed_len > RTSP_MAX_BODY_BYTES {
                    return Err(PrintError::ProtocolError(format!(
                        "RTSPS response body ({parsed_len} bytes) exceeds limit ({RTSP_MAX_BODY_BYTES})"
                    )));
                }
                if let Some(prev) = content_length
                    && prev != parsed_len
                {
                    return Err(PrintError::ProtocolError(
                        "RTSPS response contained conflicting Content-Length headers".to_owned(),
                    ));
                }
                content_length = Some(parsed_len);
            }
            headers.push((k, v));
        }
    }

    if !saw_header_end {
        return Err(PrintError::ProtocolError(format!(
            "RTSPS response exceeded maximum header limit ({RTSP_MAX_HEADER_LINES})"
        )));
    }

    let body_len = content_length.unwrap_or(0);
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        timeout(io_timeout, reader.read_exact(&mut body))
            .await
            .map_err(|_| {
                PrintError::ProtocolError("RTSPS response body read timed out".to_owned())
            })?
            .map_err(|err| {
                PrintError::ProtocolError(format!("failed reading RTSPS response body: {err}"))
            })?;
    }

    Ok(RtspResponse {
        status_code,
        reason,
        headers,
        body,
    })
}

fn expect_rtsp_ok(resp: &RtspResponse, method: &str) -> Result<(), PrintError> {
    if resp.status_code == RTSP_STATUS_OK {
        return Ok(());
    }
    Err(PrintError::ProtocolError(format!(
        "RTSPS {method} rejected with status {} {}",
        resp.status_code, resp.reason
    )))
}

fn parse_interleaved_rtp_channel(transport: &str) -> Option<u8> {
    for part in transport.split(';') {
        if let Some(range) = part.trim().strip_prefix("interleaved=") {
            let first = range.split('-').next()?;
            return first.trim().parse::<u8>().ok();
        }
    }
    None
}

enum InterleavedReadState {
    Idle,
    Header {
        buf: [u8; 3],
        pos: usize,
    },
    Payload {
        channel: u8,
        buf: Vec<u8>,
        pos: usize,
    },
    SkippingTextLine {
        bytes_read: usize,
    },
}

/// Cancel-safe RTSP TCP-interleaved (`$`) packet reader so `tokio::select!` keep-alive ticks
/// never drop partial packet state.
struct InterleavedPacketReader {
    state: InterleavedReadState,
    skipped_lines: usize,
}

impl InterleavedPacketReader {
    fn new() -> Self {
        Self {
            state: InterleavedReadState::Idle,
            skipped_lines: 0,
        }
    }

    async fn next_packet<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut BufReader<R>,
    ) -> Result<Option<(u8, Vec<u8>)>, PrintError> {
        loop {
            match &mut self.state {
                InterleavedReadState::Idle => {
                    let mut first = [0u8; 1];
                    let n = reader.read(&mut first).await.map_err(|err| {
                        PrintError::ProtocolError(format!("RTSPS interleaved read failed: {err}"))
                    })?;
                    if n == 0 {
                        return Ok(None);
                    }
                    if first[0] == b'$' {
                        self.state = InterleavedReadState::Header {
                            buf: [0u8; 3],
                            pos: 0,
                        };
                    } else {
                        self.skipped_lines += 1;
                        if self.skipped_lines > RTSP_MAX_SKIPPED_TEXT_LINES {
                            return Err(PrintError::ProtocolError(format!(
                                "RTSPS stream exceeded {RTSP_MAX_SKIPPED_TEXT_LINES} non-interleaved text lines"
                            )));
                        }
                        if first[0] != b'\n' {
                            self.state = InterleavedReadState::SkippingTextLine { bytes_read: 1 };
                        }
                    }
                }
                InterleavedReadState::Header { buf, pos } => {
                    let n = reader.read(&mut buf[*pos..]).await.map_err(|err| {
                        PrintError::ProtocolError(format!(
                            "truncated RTSPS interleaved header: {err}"
                        ))
                    })?;
                    if n == 0 {
                        return Err(PrintError::ProtocolError(
                            "truncated RTSPS interleaved header: unexpected EOF".to_owned(),
                        ));
                    }
                    *pos += n;
                    if *pos == 3 {
                        let channel = buf[0];
                        let payload_len = usize::from(u16::from_be_bytes([buf[1], buf[2]]));
                        if payload_len == 0 {
                            self.state = InterleavedReadState::Idle;
                            self.skipped_lines = 0;
                            return Ok(Some((channel, Vec::new())));
                        }
                        self.state = InterleavedReadState::Payload {
                            channel,
                            buf: vec![0u8; payload_len],
                            pos: 0,
                        };
                    }
                }
                InterleavedReadState::Payload { channel, buf, pos } => {
                    let n = reader.read(&mut buf[*pos..]).await.map_err(|err| {
                        PrintError::ProtocolError(format!(
                            "truncated RTSPS interleaved payload: {err}"
                        ))
                    })?;
                    if n == 0 {
                        return Err(PrintError::ProtocolError(
                            "truncated RTSPS interleaved payload: unexpected EOF".to_owned(),
                        ));
                    }
                    *pos += n;
                    if *pos == buf.len() {
                        let ch = *channel;
                        let payload = std::mem::take(buf);
                        self.state = InterleavedReadState::Idle;
                        self.skipped_lines = 0;
                        return Ok(Some((ch, payload)));
                    }
                }
                InterleavedReadState::SkippingTextLine { bytes_read } => {
                    let mut byte = [0u8; 1];
                    let n = reader.read(&mut byte).await.map_err(|err| {
                        PrintError::ProtocolError(format!(
                            "RTSPS interleaved text skip failed: {err}"
                        ))
                    })?;
                    if n == 0 {
                        return Ok(None);
                    }
                    *bytes_read += 1;
                    if byte[0] == b'\n' || *bytes_read >= RTSP_MAX_LINE_BYTES {
                        self.state = InterleavedReadState::Idle;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rtsp_session_header_extracts_id_and_timeout() -> Result<(), PrintError> {
        let with_timeout = parse_rtsp_session_header("A1B2C3D4;timeout=60")?;
        assert_eq!(with_timeout.session_id, "A1B2C3D4");
        assert_eq!(with_timeout.timeout_secs, Some(60));
        assert_eq!(
            keepalive_interval(with_timeout.timeout_secs),
            Duration::from_secs(30)
        );

        let mixed_case = parse_rtsp_session_header("sess_99 ; Timeout = 10 ; foo=bar")?;
        assert_eq!(mixed_case.session_id, "sess_99");
        assert_eq!(mixed_case.timeout_secs, Some(10));
        assert_eq!(
            keepalive_interval(mixed_case.timeout_secs),
            Duration::from_secs(5)
        );

        let no_timeout = parse_rtsp_session_header("plain-session")?;
        assert_eq!(no_timeout.session_id, "plain-session");
        assert_eq!(no_timeout.timeout_secs, None);
        assert_eq!(
            keepalive_interval(no_timeout.timeout_secs),
            Duration::from_secs(DEFAULT_RTSP_KEEPALIVE_SECS)
        );

        let tiny = parse_rtsp_session_header("tiny;timeout=1")?;
        assert_eq!(keepalive_interval(tiny.timeout_secs), Duration::from_secs(1));

        assert!(parse_rtsp_session_header("").is_err());
        assert!(parse_rtsp_session_header("bad\r\nid;timeout=30").is_err());
        Ok(())
    }

    #[test]
    fn format_rtsp_session_request_formats_keepalive_and_teardown() {
        let req = format_rtsp_session_request(
            "TEARDOWN",
            "rtsps://192.168.1.50:322/streaming/live/1",
            12,
            "SESS1234",
        );
        assert_eq!(
            req,
            "TEARDOWN rtsps://192.168.1.50:322/streaming/live/1 RTSP/1.0\r\n\
             CSeq: 12\r\n\
             User-Agent: owo-print\r\n\
             Session: SESS1234\r\n\r\n"
        );
    }

    fn build_sample_rtcp_interleaved_frame() -> Vec<u8> {
        // Real Bambu H2C LIVE555 RTCP SR packet: channel 1, 44 bytes (0x002c), starts with 0x80 0xC8.
        let mut frame = Vec::with_capacity(4 + 44);
        frame.extend_from_slice(b"$\x01\x00,");
        let mut payload = vec![0xAAu8; 44];
        payload[0] = 0x80;
        payload[1] = 0xC8;
        payload[2] = 0x00;
        payload[3] = 0x06;
        frame.extend_from_slice(&payload);
        frame
    }

    #[tokio::test]
    async fn read_rtsp_response_skips_pre_response_interleaved_rtcp_and_crlf()
    -> Result<(), PrintError> {
        let mut wire = build_sample_rtcp_interleaved_frame();
        // Zero-length interleaved frame and leading CRLF before RTSP status line.
        wire.extend_from_slice(b"$\x01\x00\x00\r\n");
        wire.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 4\r\nSession: SESS42\r\n\r\n");
        // Trailing RTP frame must remain untouched in reader for subsequent streaming.
        wire.extend_from_slice(b"$\x00\x00\x02\xAB\xCD");

        // Small BufReader capacity forces multi-chunk header/payload draining across fill_buf loops.
        let mut reader = BufReader::with_capacity(16, std::io::Cursor::new(wire));
        let resp = read_rtsp_response(&mut reader, Duration::from_secs(1)).await?;
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.reason, "OK");
        assert_eq!(resp.header("cseq"), Some("4"));
        assert_eq!(resp.header("session"), Some("SESS42"));

        let mut trailing = [0u8; 6];
        reader
            .read_exact(&mut trailing)
            .await
            .map_err(|err| PrintError::ProtocolError(format!("trailing read failed: {err}")))?;
        assert_eq!(&trailing, b"$\x00\x00\x02\xAB\xCD");
        Ok(())
    }

    #[tokio::test]
    async fn read_rtsp_response_enforces_pre_response_interleaved_frame_limit()
    -> Result<(), PrintError> {
        let rtcp = build_sample_rtcp_interleaved_frame();

        // Exactly RTSP_MAX_PRE_RESPONSE_INTERLEAVED_FRAMES pre-response frames succeeds.
        let mut at_limit = Vec::new();
        for _ in 0..RTSP_MAX_PRE_RESPONSE_INTERLEAVED_FRAMES {
            at_limit.extend_from_slice(&rtcp);
        }
        at_limit.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 4\r\n\r\n");
        let mut ok_reader = BufReader::new(std::io::Cursor::new(at_limit));
        let resp = read_rtsp_response(&mut ok_reader, Duration::from_secs(1)).await?;
        assert_eq!(resp.status_code, 200);

        // One over the limit fails closed.
        let mut over_limit = Vec::new();
        for _ in 0..=RTSP_MAX_PRE_RESPONSE_INTERLEAVED_FRAMES {
            over_limit.extend_from_slice(&rtcp);
        }
        over_limit.extend_from_slice(b"RTSP/1.0 200 OK\r\nCSeq: 4\r\n\r\n");
        let mut err_reader = BufReader::new(std::io::Cursor::new(over_limit));
        let err = read_rtsp_response(&mut err_reader, Duration::from_secs(1))
            .await
            .err()
            .ok_or_else(|| {
                PrintError::ProtocolError("expected error when pre-response limit exceeded".into())
            })?;
        assert!(
            matches!(err, PrintError::ProtocolError(ref m) if m.contains("interleaved")),
            "unexpected error: {err:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn read_rtsp_response_fails_closed_on_truncated_eof_crlf_cap_and_timeout()
    -> Result<(), PrintError> {
        // Immediate EOF.
        let mut eof_reader = BufReader::new(std::io::Cursor::new(Vec::<u8>::new()));
        let eof_err = read_rtsp_response(&mut eof_reader, Duration::from_secs(1))
            .await
            .err()
            .ok_or_else(|| PrintError::ProtocolError("expected EOF error".into()))?;
        assert!(matches!(eof_err, PrintError::ProtocolError(ref m) if m.contains("closed")));

        // Truncated 4-byte interleaved header.
        let mut trunc_hdr = BufReader::new(std::io::Cursor::new(b"$\x01".to_vec()));
        let hdr_err = read_rtsp_response(&mut trunc_hdr, Duration::from_secs(1))
            .await
            .err()
            .ok_or_else(|| PrintError::ProtocolError("expected truncated header error".into()))?;
        assert!(
            matches!(hdr_err, PrintError::ProtocolError(ref m) if m.contains("interleaved header")),
            "unexpected truncated header error: {hdr_err:?}"
        );

        // Truncated interleaved payload.
        let mut trunc_body = BufReader::new(std::io::Cursor::new(b"$\x01\x00\x0A\x80\xC8".to_vec()));
        let body_err = read_rtsp_response(&mut trunc_body, Duration::from_secs(1))
            .await
            .err()
            .ok_or_else(|| PrintError::ProtocolError("expected truncated payload error".into()))?;
        assert!(
            matches!(body_err, PrintError::ProtocolError(ref m) if m.contains("interleaved payload")),
            "unexpected truncated payload error: {body_err:?}"
        );

        // Excessive leading CRLF bytes (> RTSP_MAX_PRE_RESPONSE_CRLF_BYTES).
        let mut crlf_flood = vec![b'\n'; RTSP_MAX_PRE_RESPONSE_CRLF_BYTES + 1];
        crlf_flood.extend_from_slice(b"RTSP/1.0 200 OK\r\n\r\n");
        let mut crlf_reader = BufReader::new(std::io::Cursor::new(crlf_flood));
        let crlf_err = read_rtsp_response(&mut crlf_reader, Duration::from_secs(1))
            .await
            .err()
            .ok_or_else(|| PrintError::ProtocolError("expected blank-byte cap error".into()))?;
        assert!(
            matches!(crlf_err, PrintError::ProtocolError(ref m) if m.contains("blank bytes")),
            "unexpected crlf cap error: {crlf_err:?}"
        );

        // Stalled server during pre-response interleaved frame times out under io_timeout.
        let (mut writer, reader_side) = tokio::io::duplex(64);
        writer
            .write_all(b"$\x01\x00\x2C\x80\xC8")
            .await
            .map_err(|err| PrintError::ProtocolError(format!("duplex write failed: {err}")))?;
        let mut stalled_reader = BufReader::new(reader_side);
        let timeout_err = read_rtsp_response(&mut stalled_reader, Duration::from_millis(50))
            .await
            .err()
            .ok_or_else(|| PrintError::ProtocolError("expected timeout error".into()))?;
        assert!(
            matches!(timeout_err, PrintError::ProtocolError(ref m) if m.contains("timed out")),
            "unexpected timeout error: {timeout_err:?}"
        );
        drop(writer);
        Ok(())
    }
}
