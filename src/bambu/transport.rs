// SPDX-License-Identifier: Apache-2.0

//! Internal transport helpers shared across LAN FTPS and local camera clients.

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::time::timeout;

use crate::bambu::tls::handshake_pin_mismatch;
use crate::core::{AccessCode, CredentialStore, PrintError};

pub(crate) fn load_access_code(
    credentials: &dyn CredentialStore,
    serial: &str,
) -> Result<AccessCode, PrintError> {
    credentials.get_access_code(serial)?.ok_or_else(|| {
        PrintError::KeychainError(format!(
            "missing LAN access code in credential store for printer '{serial}'"
        ))
    })
}

pub(crate) fn map_handshake_error(context: &str, err: &std::io::Error) -> PrintError {
    match handshake_pin_mismatch(err) {
        Some(m) => PrintError::TlsPinMismatch {
            expected: m.expected,
            actual: m.actual,
        },
        None => PrintError::ProtocolError(format!("{context}: {err}")),
    }
}

pub(crate) async fn read_bounded_utf8_line<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_line_bytes: usize,
    io_timeout: Duration,
    protocol_label: &str,
) -> Result<String, PrintError> {
    let mut buf = Vec::with_capacity(128);
    let cap = u64::try_from(max_line_bytes)
        .ok()
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| {
            PrintError::ProtocolError(format!("{protocol_label} line limit overflows u64"))
        })?;

    let bytes_read = timeout(io_timeout, reader.take(cap).read_until(b'\n', &mut buf))
        .await
        .map_err(|_| {
            PrintError::ProtocolError(format!("{protocol_label} control read timed out"))
        })??;

    if bytes_read == 0 {
        return Err(PrintError::ProtocolError(format!(
            "{protocol_label} connection closed unexpectedly"
        )));
    }
    if buf.len() > max_line_bytes {
        return Err(PrintError::ProtocolError(format!(
            "{protocol_label} response line exceeded maximum length of {max_line_bytes} bytes"
        )));
    }

    String::from_utf8(buf).map_err(|_| {
        PrintError::ProtocolError(format!(
            "{protocol_label} server sent non-UTF-8 control response"
        ))
    })
}

pub(crate) fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0F)]));
    }
    out
}
