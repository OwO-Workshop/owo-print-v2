// SPDX-License-Identifier: Apache-2.0

//! Custom LAN TLS certificate verifier with constant-time SHA-256 leaf-certificate
//! pinning and Trust-On-First-Use (TOFU) fingerprint capture.

use std::fmt;
use std::hint::black_box;
use std::sync::{Arc, Mutex, PoisonError};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, OtherError, SignatureScheme};
use sha2::{Digest, Sha256};

use crate::core::PrintError;

/// Required hexadecimal string length of a SHA-256 certificate fingerprint.
pub const SHA256_FINGERPRINT_HEX_LEN: usize = 64;

/// Recorded SHA-256 certificate pin mismatch captured during TLS handshake verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsPinMismatchRecord {
    pub expected: String,
    pub actual: String,
}

#[derive(Debug)]
struct VerifierFailure(String, Option<TlsPinMismatchRecord>);

impl fmt::Display for VerifierFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

pub(crate) fn handshake_pin_mismatch(err: &std::io::Error) -> Option<TlsPinMismatchRecord> {
    let rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(cause))) =
        err.get_ref()?.downcast_ref::<rustls::Error>()?
    else {
        return None;
    };
    cause.downcast_ref::<VerifierFailure>()?.1.clone()
}

impl std::error::Error for VerifierFailure {}

#[derive(Default)]
struct TofuPinState {
    committed: Option<[u8; 32]>,
    pending: Option<[u8; 32]>,
}

enum PinMode {
    Pinned([u8; 32]),
    Tofu(Mutex<TofuPinState>),
}

impl fmt::Debug for PinMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Pinned(expected) => f
                .debug_tuple("Pinned")
                .field(&encode_hex_32(expected))
                .finish(),
            Self::Tofu(_) => f.debug_tuple("Tofu").finish_non_exhaustive(),
        }
    }
}

/// Custom `rustls` certificate verifier for local LAN printer self-signed certificates.
#[derive(Debug)]
pub struct PinnedLanCertVerifier {
    mode: PinMode,
    last_mismatch: Mutex<Option<TlsPinMismatchRecord>>,
    provider: Arc<CryptoProvider>,
}

impl PinnedLanCertVerifier {
    pub fn with_pin_hex(expected_sha256_hex: &str) -> Result<Self, PrintError> {
        let expected = parse_sha256_hex(expected_sha256_hex)?;
        Ok(Self {
            mode: PinMode::Pinned(expected),
            last_mismatch: Mutex::new(None),
            provider: lan_crypto_provider(),
        })
    }

    #[must_use]
    pub fn tofu() -> Self {
        Self {
            mode: PinMode::Tofu(Mutex::new(TofuPinState::default())),
            last_mismatch: Mutex::new(None),
            provider: lan_crypto_provider(),
        }
    }

    pub fn from_optional_pin(expected_sha256_hex: Option<&str>) -> Result<Self, PrintError> {
        match expected_sha256_hex {
            Some(hex) => Self::with_pin_hex(hex),
            None => Ok(Self::tofu()),
        }
    }

    #[must_use]
    pub fn captured_fingerprint_hex(&self) -> Option<String> {
        match &self.mode {
            PinMode::Pinned(expected) => Some(encode_hex_32(expected)),
            PinMode::Tofu(state) => {
                let guard = state.lock().unwrap_or_else(PoisonError::into_inner);
                guard.committed.map(|bytes| encode_hex_32(&bytes))
            }
        }
    }

    #[must_use]
    pub fn last_mismatch(&self) -> Option<TlsPinMismatchRecord> {
        self.last_mismatch
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn clear_last_mismatch(&self) {
        let mut guard = self
            .last_mismatch
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = None;
    }

    fn record_mismatch(&self, expected: &[u8; 32], actual: &[u8; 32]) -> TlsPinMismatchRecord {
        let record = TlsPinMismatchRecord {
            expected: encode_hex_32(expected),
            actual: encode_hex_32(actual),
        };
        let mut guard = self
            .last_mismatch
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *guard = Some(record.clone());
        record
    }

    fn commit_tofu_if_matching(&self, cert: &CertificateDer<'_>) -> Result<(), rustls::Error> {
        let PinMode::Tofu(state) = &self.mode else {
            return Ok(());
        };
        let actual = sha256_bytes(cert.as_ref());
        let mut guard = state.lock().map_err(|_| {
            rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                VerifierFailure("TOFU certificate pin lock poisoned".to_owned(), None),
            ))))
        })?;

        if let Some(existing) = guard.committed {
            if !constant_time_eq_32(&existing, &actual) {
                let record = self.record_mismatch(&existing, &actual);
                return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                    OtherError(Arc::new(VerifierFailure(
                        format!(
                            "TOFU-committed TLS certificate mismatch during signature check (expected {}, got {})",
                            record.expected, record.actual
                        ),
                        Some(record),
                    ))),
                )));
            }
            return Ok(());
        }

        if let Some(pending) = guard.pending
            && constant_time_eq_32(&pending, &actual)
        {
            guard.committed = Some(pending);
            guard.pending = None;
            return Ok(());
        }

        Err(rustls::Error::InvalidCertificate(CertificateError::Other(
            OtherError(Arc::new(VerifierFailure(
                "handshake signature certificate did not match verified TOFU leaf certificate"
                    .to_owned(),
                None,
            ))),
        )))
    }
}

impl ServerCertVerifier for PinnedLanCertVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if end_entity.as_ref().is_empty() {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::BadEncoding,
            ));
        }

        let actual = sha256_bytes(end_entity.as_ref());

        match &self.mode {
            PinMode::Pinned(expected) => {
                if !constant_time_eq_32(expected, &actual) {
                    let record = self.record_mismatch(expected, &actual);
                    return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                        OtherError(Arc::new(VerifierFailure(
                            format!(
                                "TLS certificate SHA-256 pin mismatch (expected {}, got {})",
                                record.expected, record.actual
                            ),
                            Some(record),
                        ))),
                    )));
                }
                self.clear_last_mismatch();
                Ok(ServerCertVerified::assertion())
            }
            PinMode::Tofu(state) => {
                let mut guard = state.lock().map_err(|_| {
                    rustls::Error::InvalidCertificate(CertificateError::Other(OtherError(
                        Arc::new(VerifierFailure(
                            "TOFU certificate pin lock poisoned".to_owned(),
                            None,
                        )),
                    )))
                })?;

                if let Some(existing) = guard.committed {
                    if !constant_time_eq_32(&existing, &actual) {
                        let record = self.record_mismatch(&existing, &actual);
                        return Err(rustls::Error::InvalidCertificate(CertificateError::Other(
                            OtherError(Arc::new(VerifierFailure(
                                format!(
                                    "TOFU-captured TLS certificate changed mid-session (expected {}, got {})",
                                    record.expected, record.actual
                                ),
                                Some(record),
                            ))),
                        )));
                    }
                } else {
                    guard.pending = Some(actual);
                }

                self.clear_last_mismatch();
                Ok(ServerCertVerified::assertion())
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let valid = verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )?;
        self.commit_tofu_if_matching(cert)?;
        Ok(valid)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        let valid = verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )?;
        self.commit_tofu_if_matching(cert)?;
        Ok(valid)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[must_use]
pub fn lan_crypto_provider() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    Arc::new(provider)
}

pub fn build_lan_tls_config(
    verifier: Arc<PinnedLanCertVerifier>,
) -> Result<Arc<ClientConfig>, PrintError> {
    let config = ClientConfig::builder_with_provider(lan_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|err| {
            PrintError::ProtocolError(format!("failed to configure TLS versions: {err}"))
        })?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    Ok(Arc::new(config))
}

#[must_use]
fn sha256_bytes(der: &[u8]) -> [u8; 32] {
    let digest = Sha256::digest(der);
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

#[must_use]
pub fn sha256_hex(der: &[u8]) -> String {
    encode_hex_32(&sha256_bytes(der))
}

pub fn parse_sha256_hex(hex: &str) -> Result<[u8; 32], PrintError> {
    if hex.len() != SHA256_FINGERPRINT_HEX_LEN {
        return Err(PrintError::ConfigError(format!(
            "tls_cert_sha256 must be exactly {SHA256_FINGERPRINT_HEX_LEN} hex characters (got {})",
            hex.len()
        )));
    }

    let mut out = [0u8; 32];
    let bytes = hex.as_bytes();
    for (idx, chunk) in bytes.as_chunks::<2>().0.iter().enumerate() {
        let hi = decode_hex_nibble(chunk[0])?;
        let lo = decode_hex_nibble(chunk[1])?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

#[must_use]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    black_box(diff) == 0
}

fn decode_hex_nibble(byte: u8) -> Result<u8, PrintError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(PrintError::ConfigError(
            "tls_cert_sha256 must contain only ASCII hexadecimal characters".to_owned(),
        )),
    }
}

fn encode_hex_32(bytes: &[u8; 32]) -> String {
    const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(SHA256_FINGERPRINT_HEX_LEN);
    for &byte in bytes {
        out.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        out.push(char::from(HEX_DIGITS[usize::from(byte & 0x0F)]));
    }
    out
}
