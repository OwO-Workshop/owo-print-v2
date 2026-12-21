// SPDX-License-Identifier: Apache-2.0

//! RTSP Basic and RFC 2617 HTTP Digest authentication state for local LAN Bambu cameras.

use std::time::Duration;

use sha2::{Digest as _, Sha256};
use tokio::io::BufReader;
use tokio::net::TcpStream;
use zeroize::Zeroizing;

use super::current_timestamp_ms;
use super::rtsps::{RTSP_STATUS_UNAUTHORIZED, RtspResponse, send_rtsp_request};
use crate::core::{AccessCode, PrintError};

const RTSP_MAX_DIGEST_CHALLENGE_BYTES: usize = 1024;
const RTSP_MAX_DIGEST_PARAM_BYTES: usize = 256;
const RTSP_MAX_DIGEST_PARAMS: usize = 16;

pub(super) struct RtspAuthState<'a> {
    username: &'a str,
    access_code: &'a AccessCode,
    basic_header: Zeroizing<String>,
    digest: Option<DigestChallenge>,
    next_cseq: u32,
}

impl<'a> RtspAuthState<'a> {
    pub(super) fn new(username: &'a str, access_code: &'a AccessCode) -> Self {
        Self {
            username,
            access_code,
            basic_header: build_basic_auth_header(username, access_code),
            digest: None,
            next_cseq: 1,
        }
    }

    fn take_cseq(&mut self) -> u32 {
        let cseq = self.next_cseq;
        self.next_cseq = self.next_cseq.saturating_add(1);
        cseq
    }

    pub(super) async fn send_request(
        &mut self,
        reader: &mut BufReader<tokio_rustls::client::TlsStream<TcpStream>>,
        method: &str,
        uri: &str,
        extra_headers: &[(&str, &str)],
        io_timeout: Duration,
    ) -> Result<RtspResponse, PrintError> {
        let cseq = self.take_cseq();
        let resp = if let Some(ref mut challenge) = self.digest {
            let digest_header =
                build_digest_auth_header(self.username, self.access_code, method, uri, challenge);
            send_rtsp_request(
                reader,
                method,
                uri,
                cseq,
                &digest_header,
                extra_headers,
                io_timeout,
            )
            .await?
        } else {
            send_rtsp_request(
                reader,
                method,
                uri,
                cseq,
                &self.basic_header,
                extra_headers,
                io_timeout,
            )
            .await?
        };

        if resp.status_code == RTSP_STATUS_UNAUTHORIZED
            && let Some(raw_challenge) = find_digest_challenge(&resp)
        {
            let mut challenge = parse_digest_challenge(raw_challenge)?;
            let retry_header = build_digest_auth_header(
                self.username,
                self.access_code,
                method,
                uri,
                &mut challenge,
            );
            self.digest = Some(challenge);
            let retry_cseq = self.take_cseq();
            return send_rtsp_request(
                reader,
                method,
                uri,
                retry_cseq,
                &retry_header,
                extra_headers,
                io_timeout,
            )
            .await;
        }

        Ok(resp)
    }
}

fn build_basic_auth_header(username: &str, access_code: &AccessCode) -> Zeroizing<String> {
    let mut raw = Zeroizing::new(Vec::with_capacity(
        username.len() + 1 + access_code.expose_secret().len(),
    ));
    raw.extend_from_slice(username.as_bytes());
    raw.push(b':');
    raw.extend_from_slice(access_code.expose_secret().as_bytes());

    let encoded = base64_encode(&raw);
    let mut header = Zeroizing::new(String::with_capacity(6 + encoded.len()));
    header.push_str("Basic ");
    header.push_str(&encoded);
    header
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DigestChallenge {
    realm: String,
    nonce: String,
    opaque: Option<String>,
    qop_auth: bool,
    algorithm_md5: bool,
    nc: u32,
}

fn find_digest_challenge(resp: &RtspResponse) -> Option<&str> {
    resp.headers.iter().find_map(|(name, value)| {
        if !name.eq_ignore_ascii_case("www-authenticate") {
            return None;
        }
        let bytes = value.as_bytes();
        if bytes.len() > 6
            && bytes[..6].eq_ignore_ascii_case(b"digest")
            && matches!(bytes[6], b' ' | b'\t')
        {
            Some(value.as_str())
        } else {
            None
        }
    })
}

fn parse_digest_challenge(header_value: &str) -> Result<DigestChallenge, PrintError> {
    if header_value.len() > RTSP_MAX_DIGEST_CHALLENGE_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "RTSPS Digest challenge exceeds maximum length ({RTSP_MAX_DIGEST_CHALLENGE_BYTES} bytes)"
        )));
    }
    let bytes = header_value.as_bytes();
    if bytes.len() <= 6
        || !bytes[..6].eq_ignore_ascii_case(b"digest")
        || !matches!(bytes[6], b' ' | b'\t')
    {
        return Err(PrintError::ProtocolError(
            "RTSPS WWW-Authenticate header is not a Digest challenge".to_owned(),
        ));
    }

    let mut pos = 6usize;
    let mut param_count = 0usize;
    let mut realm: Option<String> = None;
    let mut nonce: Option<String> = None;
    let mut opaque: Option<String> = None;
    let mut qop_auth: Option<bool> = None;
    let mut algorithm_md5: Option<bool> = None;

    while pos < bytes.len() {
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b',') {
            pos += 1;
        }
        if pos >= bytes.len() {
            break;
        }

        param_count += 1;
        if param_count > RTSP_MAX_DIGEST_PARAMS {
            return Err(PrintError::ProtocolError(format!(
                "RTSPS Digest challenge exceeded maximum parameter count ({RTSP_MAX_DIGEST_PARAMS})"
            )));
        }

        let key_start = pos;
        while pos < bytes.len()
            && (bytes[pos].is_ascii_alphanumeric() || matches!(bytes[pos], b'-' | b'_'))
        {
            pos += 1;
        }
        if pos == key_start {
            return Err(PrintError::ProtocolError(
                "malformed parameter name in RTSPS Digest challenge".to_owned(),
            ));
        }
        let key = &header_value[key_start..pos];

        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if bytes.get(pos) != Some(&b'=') {
            return Err(PrintError::ProtocolError(
                "missing '=' in RTSPS Digest challenge parameter".to_owned(),
            ));
        }
        pos += 1;

        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos >= bytes.len() {
            return Err(PrintError::ProtocolError(
                "missing value in RTSPS Digest challenge parameter".to_owned(),
            ));
        }

        let value = if bytes[pos] == b'"' {
            pos += 1;
            let mut decoded = String::new();
            let mut closed = false;
            while pos < bytes.len() {
                let ch = bytes[pos];
                if ch.is_ascii_control() {
                    return Err(PrintError::ProtocolError(
                        "RTSPS Digest challenge parameter contains control character".to_owned(),
                    ));
                }
                if ch == b'\\' {
                    pos += 1;
                    let Some(&escaped) = bytes.get(pos) else {
                        return Err(PrintError::ProtocolError(
                            "unterminated escape in RTSPS Digest challenge".to_owned(),
                        ));
                    };
                    if !escaped.is_ascii() || escaped.is_ascii_control() {
                        return Err(PrintError::ProtocolError(
                            "RTSPS Digest challenge escape contains non-ASCII or control character"
                                .to_owned(),
                        ));
                    }
                    decoded.push(char::from(escaped));
                    pos += 1;
                } else if ch == b'"' {
                    pos += 1;
                    closed = true;
                    break;
                } else {
                    let rest = &header_value[pos..];
                    let Some(c) = rest.chars().next() else {
                        break;
                    };
                    decoded.push(c);
                    pos += c.len_utf8();
                }
                if decoded.len() > RTSP_MAX_DIGEST_PARAM_BYTES {
                    return Err(PrintError::ProtocolError(format!(
                        "RTSPS Digest challenge parameter exceeds maximum length ({RTSP_MAX_DIGEST_PARAM_BYTES} bytes)"
                    )));
                }
            }
            if !closed {
                return Err(PrintError::ProtocolError(
                    "unterminated quoted string in RTSPS Digest challenge".to_owned(),
                ));
            }
            decoded
        } else {
            let val_start = pos;
            while pos < bytes.len() && !matches!(bytes[pos], b',' | b' ' | b'\t') {
                if bytes[pos].is_ascii_control() || matches!(bytes[pos], b'"' | b'\\') {
                    return Err(PrintError::ProtocolError(
                        "invalid character in RTSPS Digest challenge token".to_owned(),
                    ));
                }
                pos += 1;
            }
            let token = &header_value[val_start..pos];
            if token.is_empty() {
                return Err(PrintError::ProtocolError(
                    "empty token value in RTSPS Digest challenge".to_owned(),
                ));
            }
            if token.len() > RTSP_MAX_DIGEST_PARAM_BYTES {
                return Err(PrintError::ProtocolError(format!(
                    "RTSPS Digest challenge parameter exceeds maximum length ({RTSP_MAX_DIGEST_PARAM_BYTES} bytes)"
                )));
            }
            token.to_owned()
        };

        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
            pos += 1;
        }
        if pos < bytes.len() {
            if bytes[pos] != b',' {
                return Err(PrintError::ProtocolError(
                    "expected ',' between RTSPS Digest challenge parameters".to_owned(),
                ));
            }
            pos += 1;
        }

        if key.eq_ignore_ascii_case("realm") {
            if realm.is_some() || value.is_empty() {
                return Err(PrintError::ProtocolError(
                    "invalid or duplicate realm in RTSPS Digest challenge".to_owned(),
                ));
            }
            realm = Some(value);
        } else if key.eq_ignore_ascii_case("nonce") {
            if nonce.is_some() || value.is_empty() {
                return Err(PrintError::ProtocolError(
                    "invalid or duplicate nonce in RTSPS Digest challenge".to_owned(),
                ));
            }
            nonce = Some(value);
        } else if key.eq_ignore_ascii_case("opaque") {
            if opaque.is_some() {
                return Err(PrintError::ProtocolError(
                    "duplicate opaque in RTSPS Digest challenge".to_owned(),
                ));
            }
            opaque = Some(value);
        } else if key.eq_ignore_ascii_case("algorithm") {
            if algorithm_md5.is_some() {
                return Err(PrintError::ProtocolError(
                    "duplicate algorithm in RTSPS Digest challenge".to_owned(),
                ));
            }
            if value.eq_ignore_ascii_case("md5") {
                algorithm_md5 = Some(true);
            } else {
                return Err(PrintError::ProtocolError(
                    "unsupported algorithm in RTSPS Digest challenge (only MD5 is supported)"
                        .to_owned(),
                ));
            }
        } else if key.eq_ignore_ascii_case("qop") {
            if qop_auth.is_some() {
                return Err(PrintError::ProtocolError(
                    "duplicate qop in RTSPS Digest challenge".to_owned(),
                ));
            }
            let supports_auth = value
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("auth"));
            if !supports_auth {
                return Err(PrintError::ProtocolError(
                    "unsupported qop in RTSPS Digest challenge (only auth is supported)".to_owned(),
                ));
            }
            qop_auth = Some(true);
        }
    }

    let Some(realm) = realm else {
        return Err(PrintError::ProtocolError(
            "RTSPS Digest challenge missing required realm parameter".to_owned(),
        ));
    };
    let Some(nonce) = nonce else {
        return Err(PrintError::ProtocolError(
            "RTSPS Digest challenge missing required nonce parameter".to_owned(),
        ));
    };

    Ok(DigestChallenge {
        realm,
        nonce,
        opaque,
        qop_auth: qop_auth.unwrap_or(false),
        algorithm_md5: algorithm_md5.unwrap_or(false),
        nc: 0,
    })
}

fn build_digest_auth_header(
    username: &str,
    access_code: &AccessCode,
    method: &str,
    uri: &str,
    challenge: &mut DigestChallenge,
) -> Zeroizing<String> {
    let generated_cnonce = if challenge.qop_auth {
        let next_nc = challenge.nc.saturating_add(1);
        Some(generate_digest_cnonce(&challenge.nonce, next_nc))
    } else {
        None
    };
    build_digest_auth_header_with_cnonce(
        username,
        access_code,
        method,
        uri,
        challenge,
        generated_cnonce.as_deref(),
    )
}

fn build_digest_auth_header_with_cnonce(
    username: &str,
    access_code: &AccessCode,
    method: &str,
    uri: &str,
    challenge: &mut DigestChallenge,
    cnonce: Option<&str>,
) -> Zeroizing<String> {
    let secret = access_code.expose_secret();
    let mut ha1_input = Zeroizing::new(Vec::with_capacity(
        username.len() + 1 + challenge.realm.len() + 1 + secret.len(),
    ));
    ha1_input.extend_from_slice(username.as_bytes());
    ha1_input.push(b':');
    ha1_input.extend_from_slice(challenge.realm.as_bytes());
    ha1_input.push(b':');
    ha1_input.extend_from_slice(secret.as_bytes());
    let ha1 = md5_hex(&ha1_input);
    drop(ha1_input);

    let mut ha2_input = Vec::with_capacity(method.len() + 1 + uri.len());
    ha2_input.extend_from_slice(method.as_bytes());
    ha2_input.push(b':');
    ha2_input.extend_from_slice(uri.as_bytes());
    let ha2 = md5_hex(&ha2_input);

    let (response, qop_fields) = if challenge.qop_auth {
        challenge.nc = challenge.nc.saturating_add(1);
        let nc_hex = format!("{:08x}", challenge.nc);
        let cnonce_val = cnonce.unwrap_or("0000000000000000");
        let resp_cap = ha1.len()
            + 1
            + challenge.nonce.len()
            + 1
            + nc_hex.len()
            + 1
            + cnonce_val.len()
            + 6
            + ha2.len();
        let mut resp_input = Zeroizing::new(Vec::with_capacity(resp_cap));
        resp_input.extend_from_slice(ha1.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(challenge.nonce.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(nc_hex.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(cnonce_val.as_bytes());
        resp_input.extend_from_slice(b":auth:");
        resp_input.extend_from_slice(ha2.as_bytes());
        (md5_hex(&resp_input), Some((nc_hex, cnonce_val.to_owned())))
    } else {
        let resp_cap = ha1.len() + 1 + challenge.nonce.len() + 1 + ha2.len();
        let mut resp_input = Zeroizing::new(Vec::with_capacity(resp_cap));
        resp_input.extend_from_slice(ha1.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(challenge.nonce.as_bytes());
        resp_input.push(b':');
        resp_input.extend_from_slice(ha2.as_bytes());
        (md5_hex(&resp_input), None)
    };

    let est_cap = 128
        + username.len() * 2
        + challenge.realm.len() * 2
        + challenge.nonce.len() * 2
        + uri.len() * 2
        + response.len()
        + challenge.opaque.as_ref().map_or(0, |o| o.len() * 2 + 12)
        + qop_fields.as_ref().map_or(0, |(_, c)| c.len() * 2 + 32);
    let mut header = Zeroizing::new(String::with_capacity(est_cap));
    header.push_str("Digest ");
    push_quoted_digest_param(&mut header, "username", username);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "realm", &challenge.realm);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "nonce", &challenge.nonce);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "uri", uri);
    header.push_str(", ");
    push_quoted_digest_param(&mut header, "response", &response);
    if challenge.algorithm_md5 {
        header.push_str(", algorithm=MD5");
    }
    if let Some((nc_hex, cnonce_val)) = qop_fields {
        header.push_str(", qop=auth, nc=");
        header.push_str(&nc_hex);
        header.push_str(", ");
        push_quoted_digest_param(&mut header, "cnonce", &cnonce_val);
    }
    if let Some(ref opaque) = challenge.opaque {
        header.push_str(", ");
        push_quoted_digest_param(&mut header, "opaque", opaque);
    }
    header
}

fn push_quoted_digest_param(out: &mut String, key: &str, value: &str) {
    out.push_str(key);
    out.push_str("=\"");
    for ch in value.chars() {
        if matches!(ch, '\\' | '"') {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
}

fn generate_digest_cnonce(nonce: &str, nc: u32) -> String {
    let mut hasher = Sha256::new();
    hasher.update(nonce.as_bytes());
    hasher.update(nc.to_be_bytes());
    hasher.update(current_timestamp_ms().to_be_bytes());
    hasher.update(std::process::id().to_be_bytes());
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for byte in &digest[..8] {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        hex.push(char::from(HEX[usize::from(byte >> 4)]));
        hex.push(char::from(HEX[usize::from(byte & 0x0F)]));
    }
    hex
}

fn md5_hex(input: &[u8]) -> Zeroizing<String> {
    use md5::{Digest, Md5};
    const HEX: &[u8; 16] = b"0123456789abcdef";

    let digest: Zeroizing<[u8; 16]> = Zeroizing::new(Md5::digest(input).into());
    let mut out = Zeroizing::new(String::with_capacity(32));
    for byte in digest.iter().copied() {
        out.push(char::from(HEX[usize::from(byte >> 4)]));
        out.push(char::from(HEX[usize::from(byte & 0x0F)]));
    }
    out
}

fn base64_encode(input: &[u8]) -> Zeroizing<String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let cap = input.len().div_ceil(3).saturating_mul(4);
    let mut out = Zeroizing::new(String::with_capacity(cap));
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
        let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(char::from(TABLE[((triple >> 18) & 0x3F) as usize]));
        out.push(char::from(TABLE[((triple >> 12) & 0x3F) as usize]));
        if chunk.len() > 1 {
            out.push(char::from(TABLE[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(char::from(TABLE[(triple & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_digest_challenge_handles_live555_and_computes_response() -> Result<(), PrintError> {
        let code = AccessCode::parse("12345678")?;
        let uri = "rtsps://192.168.1.143:322/streaming/live/1";
        let mut classic = parse_digest_challenge(
            r#"Digest realm="LIVE555 Streaming Media", nonce="1a2b3c4d5e6f7081""#,
        )?;
        let hdr = build_digest_auth_header_with_cnonce("bblp", &code, "DESCRIBE", uri, &mut classic, None);
        assert!(hdr.starts_with("Digest username=\"bblp\""));
        assert!(!hdr.contains("12345678"));
        Ok(())
    }
}
