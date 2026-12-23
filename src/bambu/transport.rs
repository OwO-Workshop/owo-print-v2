// SPDX-License-Identifier: Apache-2.0

//! Internal transport helpers shared across LAN MQTT, FTPS, and local camera clients.

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, BufReader};
use tokio::time::timeout;

use crate::bambu::tls::handshake_pin_mismatch;
use crate::core::{AccessCode, CredentialStore, PrintError, local_network_denied_message_for_io};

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
    if let Some(m) = handshake_pin_mismatch(err) {
        return PrintError::TlsPinMismatch {
            expected: m.expected,
            actual: m.actual,
        };
    }
    if let Some(msg) = local_network_denied_message_for_io(err, context) {
        return PrintError::LocalNetworkDenied(msg);
    }
    PrintError::ProtocolError(format!("{context}: {err}"))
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

/// Pins the current OS thread to macOS `QOS_CLASS_UTILITY` so background MQTT/FTPS
/// workers schedule on Apple Silicon Efficiency cores. No-op on non-macOS targets.
pub(crate) fn pin_current_thread_utility_qos() {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `pthread_set_qos_class_self_np` only adjusts the calling thread's QoS
        // class using the documented `libc::qos_class_t::QOS_CLASS_UTILITY` enum variant.
        let rc = unsafe {
            libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_UTILITY, 0)
        };
        if rc != 0 {
            eprintln!("owo-printd: failed to pin worker thread to QOS_CLASS_UTILITY (errno={rc})");
        }
    }
}

/// Spawns a named OS worker thread pinned to `QOS_CLASS_UTILITY` on macOS.
pub(crate) fn spawn_utility_thread<F>(
    name: &str,
    f: F,
) -> Result<std::thread::JoinHandle<()>, PrintError>
where
    F: FnOnce() + Send + 'static,
{
    std::thread::Builder::new()
        .name(name.to_owned())
        .spawn(move || {
            pin_current_thread_utility_qos();
            f();
        })
        .map_err(|err| PrintError::ProtocolError(format!("failed spawning {name} thread: {err}")))
}

#[cfg(all(test, target_os = "macos"))]
pub(crate) fn current_thread_qos_class() -> Result<u32, libc::c_int> {
    let mut qos = libc::qos_class_t::QOS_CLASS_UNSPECIFIED;
    let mut rel_prio: libc::c_int = 0;
    // SAFETY: `pthread_self()` returns the calling thread handle and both out-pointers are valid.
    let rc =
        unsafe { libc::pthread_get_qos_class_np(libc::pthread_self(), &mut qos, &mut rel_prio) };
    if rc == 0 { Ok(qos as u32) } else { Err(rc) }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn utility_worker_thread_runs_at_qos_class_utility_without_mutating_caller()
    -> Result<(), PrintError> {
        let caller_before = current_thread_qos_class().map_err(|rc| {
            PrintError::ProtocolError(format!("pthread_get_qos_class_np failed: {rc}"))
        })?;
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = spawn_utility_thread("owo-utility-qos-test", move || {
            let _ = tx.send(current_thread_qos_class());
        })?;
        handle
            .join()
            .map_err(|_| PrintError::ProtocolError("utility worker thread panicked".to_owned()))?;
        let worker_qos = rx
            .recv()
            .map_err(|err| PrintError::ProtocolError(format!("missing worker QoS: {err}")))?
            .map_err(|rc| {
                PrintError::ProtocolError(format!("worker pthread_get_qos_class_np failed: {rc}"))
            })?;
        let caller_after = current_thread_qos_class().map_err(|rc| {
            PrintError::ProtocolError(format!("pthread_get_qos_class_np failed: {rc}"))
        })?;

        assert_eq!(worker_qos, libc::qos_class_t::QOS_CLASS_UTILITY as u32);
        assert_eq!(caller_before, caller_after);
        Ok(())
    }
}
