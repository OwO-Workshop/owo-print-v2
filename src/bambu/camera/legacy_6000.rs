// SPDX-License-Identifier: Apache-2.0

//! Pure-Rust P1/A1 fallback local camera streamer over Bambu's custom `:6000`
//! binary JPEG-over-TLS protocol (80-byte auth packet + 16-byte LE frame headers).

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::bambu::camera::{
    BAMBU_CAMERA_USERNAME, BambuCameraConfig, CAMERA_SHUTDOWN_TIMEOUT_SECS, current_timestamp_ms,
};
use crate::bambu::tls::{PinnedLanCertVerifier, build_lan_tls_config};
use crate::bambu::transport::map_handshake_error;
use crate::core::{
    AccessCode, CameraFrame, CameraFrameFormat, CameraFrameStream, PrintError,
    translate_lan_io_error,
};

pub const LEGACY_AUTH_PACKET_LEN: usize = 80;
pub const LEGACY_AUTH_MAGIC: u32 = 0x0000_0040;
pub const LEGACY_AUTH_COMMAND: u32 = 0x0000_3000;
const LEGACY_AUTH_FIELD_LEN: usize = 32;
pub const LEGACY_FRAME_HEADER_LEN: usize = 16;
pub const JPEG_SOI: [u8; 2] = [0xFF, 0xD8];
pub const JPEG_EOI: [u8; 2] = [0xFF, 0xD9];
pub const MIN_JPEG_BYTES: usize = 4;

#[derive(Clone)]
pub struct LegacyAuthPacket([u8; LEGACY_AUTH_PACKET_LEN]);

impl Zeroize for LegacyAuthPacket {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl Drop for LegacyAuthPacket {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for LegacyAuthPacket {}

impl fmt::Debug for LegacyAuthPacket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LegacyAuthPacket")
            .field("len", &LEGACY_AUTH_PACKET_LEN)
            .field("credentials", &"[REDACTED]")
            .finish()
    }
}

impl LegacyAuthPacket {
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; LEGACY_AUTH_PACKET_LEN] {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyFrameHeader {
    pub payload_len: u32,
    pub flags: u32,
    pub reserved: [u8; 8],
}

pub fn build_legacy_auth_packet(
    username: &str,
    access_code: &AccessCode,
) -> Result<LegacyAuthPacket, PrintError> {
    let user_bytes = username.as_bytes();
    if user_bytes.is_empty() || user_bytes.len() > LEGACY_AUTH_FIELD_LEN || user_bytes.contains(&0)
    {
        return Err(PrintError::ProtocolError(format!(
            "camera username must be 1..={LEGACY_AUTH_FIELD_LEN} non-NUL bytes"
        )));
    }

    let code_bytes = access_code.expose_secret().as_bytes();
    if code_bytes.is_empty() || code_bytes.len() > LEGACY_AUTH_FIELD_LEN || code_bytes.contains(&0)
    {
        return Err(PrintError::InvalidAccessCode(format!(
            "camera access code must be 1..={LEGACY_AUTH_FIELD_LEN} non-NUL bytes"
        )));
    }

    let mut buf = [0u8; LEGACY_AUTH_PACKET_LEN];
    buf[0x00..0x04].copy_from_slice(&LEGACY_AUTH_MAGIC.to_le_bytes());
    buf[0x04..0x08].copy_from_slice(&LEGACY_AUTH_COMMAND.to_le_bytes());
    buf[0x10..0x10 + user_bytes.len()].copy_from_slice(user_bytes);
    buf[0x30..0x30 + code_bytes.len()].copy_from_slice(code_bytes);

    Ok(LegacyAuthPacket(buf))
}

pub fn parse_legacy_frame_header(
    header: &[u8; LEGACY_FRAME_HEADER_LEN],
    max_frame_bytes: usize,
) -> Result<LegacyFrameHeader, PrintError> {
    let payload_len = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let flags = u32::from_le_bytes([header[4], header[5], header[6], header[7]]);
    let mut reserved = [0u8; 8];
    reserved.copy_from_slice(&header[8..16]);

    let len_usize = usize::try_from(payload_len)
        .map_err(|_| PrintError::ProtocolError("camera frame length overflows usize".to_owned()))?;

    if len_usize < MIN_JPEG_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "camera frame length {payload_len} is below minimum JPEG size ({MIN_JPEG_BYTES} bytes)"
        )));
    }
    if len_usize > max_frame_bytes {
        return Err(PrintError::ProtocolError(format!(
            "camera frame length {payload_len} exceeds maximum allowed frame size ({max_frame_bytes} bytes)"
        )));
    }

    Ok(LegacyFrameHeader {
        payload_len,
        flags,
        reserved,
    })
}

pub fn validate_jpeg_frame(bytes: &[u8]) -> Result<(), PrintError> {
    if bytes.len() < MIN_JPEG_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "JPEG camera frame too short ({} bytes)",
            bytes.len()
        )));
    }
    if !bytes.starts_with(&JPEG_SOI) {
        return Err(PrintError::ProtocolError(
            "camera frame payload missing JPEG SOI marker (0xFF 0xD8)".to_owned(),
        ));
    }
    if !bytes.ends_with(&JPEG_EOI) {
        return Err(PrintError::ProtocolError(
            "camera frame payload missing JPEG EOI marker (0xFF 0xD9)".to_owned(),
        ));
    }
    Ok(())
}

pub async fn read_legacy_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_frame_bytes: usize,
) -> Result<Option<CameraFrame>, PrintError> {
    let mut header = [0u8; LEGACY_FRAME_HEADER_LEN];
    let first_read = reader.read(&mut header).await.map_err(|err| {
        PrintError::ProtocolError(format!("failed reading :6000 frame header: {err}"))
    })?;
    if first_read == 0 {
        return Ok(None);
    }
    if first_read < LEGACY_FRAME_HEADER_LEN {
        reader
            .read_exact(&mut header[first_read..])
            .await
            .map_err(|err| {
                PrintError::ProtocolError(format!(
                    "truncated :6000 frame header after {first_read} bytes: {err}"
                ))
            })?;
    }

    let parsed = parse_legacy_frame_header(&header, max_frame_bytes)?;
    let payload_len = usize::try_from(parsed.payload_len)
        .map_err(|_| PrintError::ProtocolError("camera frame length overflows usize".to_owned()))?;

    let mut payload = vec![0u8; payload_len];
    reader.read_exact(&mut payload).await.map_err(|err| {
        PrintError::ProtocolError(format!("truncated :6000 JPEG frame payload: {err}"))
    })?;

    validate_jpeg_frame(&payload)?;

    Ok(Some(CameraFrame {
        format: CameraFrameFormat::Jpeg,
        bytes: payload,
        timestamp_ms: current_timestamp_ms(),
        width: None,
        height: None,
    }))
}

pub(crate) async fn start_legacy_6000_stream(
    config: &BambuCameraConfig,
    access_code: AccessCode,
    verifier: Arc<PinnedLanCertVerifier>,
) -> Result<CameraFrameStream, PrintError> {
    let tls_config = build_lan_tls_config(Arc::clone(&verifier))?;
    let connector = TlsConnector::from(tls_config);
    let server_name = ServerName::IpAddress(IpAddr::V4(config.addr.ip().addr()).into());

    let tcp = timeout(
        config.io_timeout,
        TcpStream::connect(config.addr.to_socket_addr()),
    )
    .await
    .map_err(|_| {
        PrintError::ProtocolError(format!(
            "timed out connecting to legacy camera port {}",
            config.addr
        ))
    })?
    .map_err(|err| translate_lan_io_error(err, &config.addr.to_string()))?;

    let mut tls = timeout(config.io_timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| PrintError::ProtocolError("legacy camera TLS handshake timed out".to_owned()))?
        .map_err(|err| map_handshake_error("legacy camera TLS handshake failed", &err))?;

    let auth_packet = build_legacy_auth_packet(BAMBU_CAMERA_USERNAME, &access_code)?;
    drop(access_code);

    let write_res = timeout(config.io_timeout, async {
        tls.write_all(auth_packet.as_bytes()).await?;
        tls.flush().await
    })
    .await;
    drop(auth_packet);

    write_res
        .map_err(|_| PrintError::ProtocolError("legacy camera auth write timed out".to_owned()))?
        .map_err(|err| {
            PrintError::ProtocolError(format!("legacy camera auth write failed: {err}"))
        })?;

    let (tx, rx) = mpsc::channel(config.channel_capacity);
    let max_frame_bytes = config.max_frame_bytes;

    tokio::spawn(async move {
        loop {
            let next_frame = tokio::select! {
                biased;
                () = tx.closed() => break,
                res = read_legacy_frame(&mut tls, max_frame_bytes) => res,
            };

            match next_frame {
                Ok(Some(frame)) => {
                    if tx.send(Ok(frame)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(err) => {
                    let _ = tx.send(Err(err)).await;
                    break;
                }
            }
        }
        let _ = timeout(
            Duration::from_secs(CAMERA_SHUTDOWN_TIMEOUT_SECS),
            tls.shutdown(),
        )
        .await;
    });

    Ok(rx)
}
