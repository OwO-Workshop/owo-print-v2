// SPDX-License-Identifier: Apache-2.0

//! RTSPS `DESCRIBE` SDP video track parsing, authority-pinned control URI resolution, and base64
//! `sprop-parameter-sets` / `sprop-vps`/`sprop-sps`/`sprop-pps` decoding.

use crate::core::PrintError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RtspsVideoCodec {
    H264,
    Hevc,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtspsSdpInfo {
    pub control_uri: String,
    pub codec: RtspsVideoCodec,
    pub sprop_nalus: Vec<Vec<u8>>,
}

pub fn parse_sdp_video_track(sdp: &str, base_url: &str) -> Result<RtspsSdpInfo, PrintError> {
    let mut in_video_section = false;
    let mut saw_video_section = false;
    let mut codec = RtspsVideoCodec::H264;
    let mut track_control: Option<String> = None;
    let mut sprop_nalus = Vec::new();

    for raw_line in sdp.lines() {
        let line = raw_line.trim_end_matches('\r');
        if let Some(media) = line.strip_prefix("m=") {
            in_video_section = media.starts_with("video ");
            if in_video_section {
                saw_video_section = true;
            }
            continue;
        }
        if !in_video_section {
            continue;
        }
        if let Some(rtpmap) = line.strip_prefix("a=rtpmap:") {
            let upper = rtpmap.to_ascii_uppercase();
            if upper.contains("H265/") || upper.contains("HEVC/") {
                codec = RtspsVideoCodec::Hevc;
            } else if upper.contains("H264/") {
                codec = RtspsVideoCodec::H264;
            }
        } else if let Some(control) = line.strip_prefix("a=control:") {
            let trimmed = control.trim();
            if !trimmed.is_empty() && trimmed != "*" {
                track_control = Some(trimmed.to_owned());
            }
        } else if let Some(fmtp) = line.strip_prefix("a=fmtp:") {
            let params_str = fmtp
                .trim()
                .split_once(' ')
                .map_or(fmtp.trim(), |(_, rest)| rest.trim());
            for param in params_str.split(';') {
                let item = param.trim();
                let sprop_list = item
                    .strip_prefix("sprop-parameter-sets=")
                    .or_else(|| item.strip_prefix("sprop-vps="))
                    .or_else(|| item.strip_prefix("sprop-sps="))
                    .or_else(|| item.strip_prefix("sprop-pps="));
                if let Some(sprop) = sprop_list {
                    for b64_nal in sprop.split(',') {
                        let trimmed = b64_nal.trim();
                        if !trimmed.is_empty() {
                            let decoded = base64_decode(trimmed)?;
                            if !decoded.is_empty() {
                                sprop_nalus.push(decoded);
                            }
                        }
                    }
                }
            }
        }
    }

    if !saw_video_section {
        return Err(PrintError::ProtocolError(
            "RTSPS SDP response did not advertise a video media section".to_owned(),
        ));
    }

    let control_uri = resolve_sdp_control_uri(track_control.as_deref(), base_url)?;

    Ok(RtspsSdpInfo {
        control_uri,
        codec,
        sprop_nalus,
    })
}

fn resolve_sdp_control_uri(
    track_control: Option<&str>,
    base_url: &str,
) -> Result<String, PrintError> {
    let Some(ctrl) = track_control else {
        return Ok(base_url.to_owned());
    };

    if ctrl
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(PrintError::ProtocolError(
            "RTSPS SDP a=control contains invalid whitespace or control characters".to_owned(),
        ));
    }

    let (base_authority, base_host_only) = parse_base_rtsp_authority(base_url)?;

    if let Some((scheme, rest)) = ctrl.split_once("://") {
        if !(scheme.eq_ignore_ascii_case("rtsps") || scheme.eq_ignore_ascii_case("rtsp")) {
            return Err(PrintError::NonLanAddressRejected(format!(
                "RTSPS SDP a=control used disallowed scheme '{scheme}'"
            )));
        }

        let (ctrl_authority, ctrl_path) = match rest.find(['/', '?']) {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };

        let authority_matches = !ctrl_authority.contains('@')
            && (ctrl_authority == base_authority
                || (base_authority.ends_with(":322") && ctrl_authority == base_host_only));
        if !authority_matches {
            return Err(PrintError::NonLanAddressRejected(
                "RTSPS SDP a=control redirected outside the pinned printer authority".to_owned(),
            ));
        }

        return Ok(format!("rtsps://{base_authority}{ctrl_path}"));
    }

    if let Some(colon_idx) = ctrl.find(':') {
        let slash_idx = ctrl.find('/').unwrap_or(ctrl.len());
        if colon_idx < slash_idx {
            return Err(PrintError::NonLanAddressRejected(
                "RTSPS SDP a=control contains an unexpected URI scheme".to_owned(),
            ));
        }
    }

    if ctrl.starts_with('/') {
        Ok(format!("rtsps://{base_authority}{ctrl}"))
    } else {
        let trimmed_base = base_url.trim_end_matches('/');
        Ok(format!("{trimmed_base}/{ctrl}"))
    }
}

fn parse_base_rtsp_authority(base_url: &str) -> Result<(&str, &str), PrintError> {
    let rest = base_url.strip_prefix("rtsps://").ok_or_else(|| {
        PrintError::ProtocolError("RTSPS base_url must start with 'rtsps://'".to_owned())
    })?;
    let authority = rest.split('/').next().unwrap_or(rest);
    if authority.is_empty() {
        return Err(PrintError::ProtocolError(
            "RTSPS base_url missing host authority".to_owned(),
        ));
    }
    let host_only = authority
        .rsplit_once(':')
        .map_or(authority, |(host, _)| host);
    Ok((authority, host_only))
}

fn base64_decode(input: &str) -> Result<Vec<u8>, PrintError> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return Err(PrintError::ProtocolError(
            "invalid base64 length in SDP parameter".to_owned(),
        ));
    }

    let chunks = bytes.as_chunks::<4>().0;
    let last_idx = chunks.len() - 1;
    let mut out = Vec::with_capacity(chunks.len() * 3);

    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx == last_idx;
        let v0 = decode_b64_byte(chunk[0])?;
        let v1 = decode_b64_byte(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));

        if chunk[2] == b'=' {
            if !is_last || chunk[3] != b'=' {
                return Err(PrintError::ProtocolError(
                    "invalid base64 padding in SDP parameter".to_owned(),
                ));
            }
            continue;
        }

        let v2 = decode_b64_byte(chunk[2])?;
        out.push((v1 << 4) | (v2 >> 2));

        if chunk[3] == b'=' {
            if !is_last {
                return Err(PrintError::ProtocolError(
                    "invalid base64 padding in SDP parameter".to_owned(),
                ));
            }
            continue;
        }

        let v3 = decode_b64_byte(chunk[3])?;
        out.push((v2 << 6) | v3);
    }
    Ok(out)
}

fn decode_b64_byte(byte: u8) -> Result<u8, PrintError> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(PrintError::ProtocolError(
            "invalid base64 character in SDP parameter".to_owned(),
        )),
    }
}
