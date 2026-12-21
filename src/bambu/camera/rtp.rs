// SPDX-License-Identifier: Apache-2.0

//! RFC 3550 RTP parsing and RFC 6184 H.264 / RFC 7798 HEVC Annex-B depacketizers.

use super::sdp::RtspsVideoCodec;
use crate::core::PrintError;

const RTP_MIN_HEADER_LEN: usize = 12;
const RTP_VERSION_2: u8 = 2;
const ANNEX_B_START_CODE: [u8; 4] = [0x00, 0x00, 0x00, 0x01];
const H264_NAL_STAP_A: u8 = 24;
const H264_NAL_FU_A: u8 = 28;
const HEVC_NAL_AP: u8 = 48;
const HEVC_NAL_FU: u8 = 49;

struct ParsedRtpPacket<'a> {
    marker: bool,
    timestamp: u32,
    payload: &'a [u8],
}

fn parse_rtp_packet(rtp_packet: &[u8]) -> Result<ParsedRtpPacket<'_>, PrintError> {
    if rtp_packet.len() < RTP_MIN_HEADER_LEN {
        return Err(PrintError::ProtocolError(format!(
            "RTP packet shorter than {RTP_MIN_HEADER_LEN}-byte header ({} bytes)",
            rtp_packet.len()
        )));
    }

    let version = rtp_packet[0] >> 6;
    if version != RTP_VERSION_2 {
        return Err(PrintError::ProtocolError(format!(
            "unsupported RTP version {version} (expected {RTP_VERSION_2})"
        )));
    }

    let padding = (rtp_packet[0] & 0x20) != 0;
    let extension = (rtp_packet[0] & 0x10) != 0;
    let csrc_count = usize::from(rtp_packet[0] & 0x0F);
    let marker = (rtp_packet[1] & 0x80) != 0;
    let timestamp =
        u32::from_be_bytes([rtp_packet[4], rtp_packet[5], rtp_packet[6], rtp_packet[7]]);

    let mut offset = RTP_MIN_HEADER_LEN
        .checked_add(csrc_count * 4)
        .ok_or_else(|| PrintError::ProtocolError("RTP CSRC offset overflow".to_owned()))?;
    if offset > rtp_packet.len() {
        return Err(PrintError::ProtocolError(
            "RTP packet truncated inside CSRC list".to_owned(),
        ));
    }

    if extension {
        let ext_end = offset
            .checked_add(4)
            .ok_or_else(|| PrintError::ProtocolError("RTP extension offset overflow".to_owned()))?;
        let ext_hdr = rtp_packet.get(offset..ext_end).ok_or_else(|| {
            PrintError::ProtocolError("RTP packet truncated inside extension header".to_owned())
        })?;
        let ext_words = usize::from(u16::from_be_bytes([ext_hdr[2], ext_hdr[3]]));
        let ext_bytes = ext_words
            .checked_mul(4)
            .ok_or_else(|| PrintError::ProtocolError("RTP extension length overflow".to_owned()))?;
        offset = ext_end
            .checked_add(ext_bytes)
            .ok_or_else(|| PrintError::ProtocolError("RTP extension end overflow".to_owned()))?;
        if offset > rtp_packet.len() {
            return Err(PrintError::ProtocolError(
                "RTP packet truncated inside header extension".to_owned(),
            ));
        }
    }

    let mut payload_end = rtp_packet.len();
    if padding {
        let pad_len = usize::from(*rtp_packet.last().ok_or_else(|| {
            PrintError::ProtocolError("empty RTP packet with padding flag".to_owned())
        })?);
        let available = payload_end
            .checked_sub(offset)
            .ok_or_else(|| PrintError::ProtocolError("RTP payload bounds underflow".to_owned()))?;
        if pad_len == 0 || pad_len > available {
            return Err(PrintError::ProtocolError(
                "invalid RTP padding length".to_owned(),
            ));
        }
        payload_end = payload_end
            .checked_sub(pad_len)
            .ok_or_else(|| PrintError::ProtocolError("RTP padding underflow".to_owned()))?;
    }

    Ok(ParsedRtpPacket {
        marker,
        timestamp,
        payload: &rtp_packet[offset..payload_end],
    })
}

#[derive(Debug)]
pub struct H264RtpDepacketizer {
    max_frame_bytes: usize,
    pending_sprop_nalus: Vec<Vec<u8>>,
    current_timestamp: Option<u32>,
    access_unit: Vec<u8>,
    fragment_buffer: Vec<u8>,
    in_fragment: bool,
}

impl H264RtpDepacketizer {
    #[must_use]
    pub fn new(max_frame_bytes: usize, sprop_nalus: Vec<Vec<u8>>) -> Self {
        Self {
            max_frame_bytes,
            pending_sprop_nalus: sprop_nalus,
            current_timestamp: None,
            access_unit: Vec::new(),
            fragment_buffer: Vec::new(),
            in_fragment: false,
        }
    }

    pub fn push_rtp_packet(&mut self, rtp_packet: &[u8]) -> Result<Vec<Vec<u8>>, PrintError> {
        let parsed = parse_rtp_packet(rtp_packet)?;
        if parsed.payload.is_empty() {
            return Ok(Vec::new());
        }

        let mut completed = Vec::new();
        if let Some(prev_ts) = self.current_timestamp
            && prev_ts != parsed.timestamp
        {
            self.in_fragment = false;
            self.fragment_buffer.clear();
            if !self.access_unit.is_empty() {
                completed.push(std::mem::take(&mut self.access_unit));
            }
        }
        self.current_timestamp = Some(parsed.timestamp);

        let payload = parsed.payload;
        let nal_type = payload[0] & 0x1F;
        match nal_type {
            1..=23 => {
                self.in_fragment = false;
                self.fragment_buffer.clear();
                self.append_annex_b_nal(payload)?;
            }
            H264_NAL_STAP_A => {
                self.in_fragment = false;
                self.fragment_buffer.clear();
                let mut pos = 1usize;
                while pos < payload.len() {
                    let len_end = pos.checked_add(2).ok_or_else(|| {
                        PrintError::ProtocolError("STAP-A length offset overflow".to_owned())
                    })?;
                    let len_bytes = payload.get(pos..len_end).ok_or_else(|| {
                        PrintError::ProtocolError("truncated STAP-A NALU length".to_owned())
                    })?;
                    let nal_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
                    let nal_end = len_end.checked_add(nal_len).ok_or_else(|| {
                        PrintError::ProtocolError("STAP-A NALU offset overflow".to_owned())
                    })?;
                    let nal = payload.get(len_end..nal_end).ok_or_else(|| {
                        PrintError::ProtocolError("truncated STAP-A NALU payload".to_owned())
                    })?;
                    if !nal.is_empty() {
                        self.append_annex_b_nal(nal)?;
                    }
                    pos = nal_end;
                }
            }
            H264_NAL_FU_A => {
                if payload.len() < 2 {
                    return Err(PrintError::ProtocolError(
                        "truncated H.264 FU-A fragment".to_owned(),
                    ));
                }
                let fu_indicator = payload[0];
                let fu_header = payload[1];
                let is_start = (fu_header & 0x80) != 0;
                let is_end = (fu_header & 0x40) != 0;
                if is_start && is_end {
                    self.in_fragment = false;
                    self.fragment_buffer.clear();
                    return Err(PrintError::ProtocolError(
                        "invalid H.264 FU-A packet with both S and E bits set".to_owned(),
                    ));
                }

                let reconstructed_nal_header = (fu_indicator & 0xE0) | (fu_header & 0x1F);
                let frag = &payload[2..];

                if is_start {
                    self.fragment_buffer.clear();
                    self.in_fragment = true;
                    let needed = 1usize.checked_add(frag.len()).ok_or_else(|| {
                        PrintError::ProtocolError("FU-A fragment length overflow".to_owned())
                    })?;
                    if needed > self.max_frame_bytes {
                        self.in_fragment = false;
                        return Err(PrintError::ProtocolError(format!(
                            "RTSPS FU-A fragment exceeds max_frame_bytes ({})",
                            self.max_frame_bytes
                        )));
                    }
                    self.fragment_buffer.push(reconstructed_nal_header);
                    self.fragment_buffer.extend_from_slice(frag);
                } else if self.in_fragment {
                    let next_len = self
                        .fragment_buffer
                        .len()
                        .checked_add(frag.len())
                        .ok_or_else(|| {
                            PrintError::ProtocolError("FU-A reassembly length overflow".to_owned())
                        })?;
                    if next_len > self.max_frame_bytes {
                        self.in_fragment = false;
                        self.fragment_buffer.clear();
                        return Err(PrintError::ProtocolError(format!(
                            "RTSPS FU-A reassembled frame exceeds max_frame_bytes ({})",
                            self.max_frame_bytes
                        )));
                    }
                    self.fragment_buffer.extend_from_slice(frag);
                }

                if is_end && self.in_fragment {
                    let assembled = std::mem::take(&mut self.fragment_buffer);
                    self.in_fragment = false;
                    self.append_annex_b_nal(&assembled)?;
                }
            }
            _ => {}
        }

        if parsed.marker && !self.access_unit.is_empty() {
            completed.push(std::mem::take(&mut self.access_unit));
        }

        Ok(completed)
    }

    fn append_annex_b_nal(&mut self, nal: &[u8]) -> Result<(), PrintError> {
        if !self.pending_sprop_nalus.is_empty() {
            let sprops = std::mem::take(&mut self.pending_sprop_nalus);
            for sprop in sprops {
                self.push_bounded_nal(&sprop)?;
            }
        }
        self.push_bounded_nal(nal)
    }

    fn push_bounded_nal(&mut self, nal: &[u8]) -> Result<(), PrintError> {
        let added = ANNEX_B_START_CODE
            .len()
            .checked_add(nal.len())
            .and_then(|v| self.access_unit.len().checked_add(v))
            .ok_or_else(|| {
                PrintError::ProtocolError("RTSPS Annex-B frame length overflow".to_owned())
            })?;
        if added > self.max_frame_bytes {
            self.access_unit.clear();
            return Err(PrintError::ProtocolError(format!(
                "RTSPS Annex-B access unit exceeds max_frame_bytes ({})",
                self.max_frame_bytes
            )));
        }
        self.access_unit.extend_from_slice(&ANNEX_B_START_CODE);
        self.access_unit.extend_from_slice(nal);
        Ok(())
    }
}

#[derive(Debug)]
pub struct HevcRtpDepacketizer {
    max_frame_bytes: usize,
    pending_sprop_nalus: Vec<Vec<u8>>,
    current_timestamp: Option<u32>,
    access_unit: Vec<u8>,
    fragment_buffer: Vec<u8>,
    in_fragment: bool,
}

impl HevcRtpDepacketizer {
    #[must_use]
    pub fn new(max_frame_bytes: usize, sprop_nalus: Vec<Vec<u8>>) -> Self {
        Self {
            max_frame_bytes,
            pending_sprop_nalus: sprop_nalus,
            current_timestamp: None,
            access_unit: Vec::new(),
            fragment_buffer: Vec::new(),
            in_fragment: false,
        }
    }

    pub fn push_rtp_packet(&mut self, rtp_packet: &[u8]) -> Result<Vec<Vec<u8>>, PrintError> {
        let parsed = parse_rtp_packet(rtp_packet)?;
        if parsed.payload.len() < 2 {
            return Ok(Vec::new());
        }

        let mut completed = Vec::new();
        if let Some(prev_ts) = self.current_timestamp
            && prev_ts != parsed.timestamp
        {
            self.in_fragment = false;
            self.fragment_buffer.clear();
            if !self.access_unit.is_empty() {
                completed.push(std::mem::take(&mut self.access_unit));
            }
        }
        self.current_timestamp = Some(parsed.timestamp);

        let payload = parsed.payload;
        let nal_type = (payload[0] >> 1) & 0x3F;
        match nal_type {
            0..=47 => {
                self.in_fragment = false;
                self.fragment_buffer.clear();
                self.append_annex_b_nal(payload)?;
            }
            HEVC_NAL_AP => {
                self.in_fragment = false;
                self.fragment_buffer.clear();
                let mut pos = 2usize;
                while pos < payload.len() {
                    let len_end = pos.checked_add(2).ok_or_else(|| {
                        PrintError::ProtocolError("HEVC AP length offset overflow".to_owned())
                    })?;
                    let len_bytes = payload.get(pos..len_end).ok_or_else(|| {
                        PrintError::ProtocolError("truncated HEVC AP NALU length".to_owned())
                    })?;
                    let nal_len = usize::from(u16::from_be_bytes([len_bytes[0], len_bytes[1]]));
                    let nal_end = len_end.checked_add(nal_len).ok_or_else(|| {
                        PrintError::ProtocolError("HEVC AP NALU offset overflow".to_owned())
                    })?;
                    let nal = payload.get(len_end..nal_end).ok_or_else(|| {
                        PrintError::ProtocolError("truncated HEVC AP NALU payload".to_owned())
                    })?;
                    if !nal.is_empty() {
                        self.append_annex_b_nal(nal)?;
                    }
                    pos = nal_end;
                }
            }
            HEVC_NAL_FU => {
                if payload.len() < 3 {
                    return Err(PrintError::ProtocolError(
                        "truncated HEVC FU fragment".to_owned(),
                    ));
                }
                let hdr0 = payload[0];
                let hdr1 = payload[1];
                let fu_header = payload[2];
                let is_start = (fu_header & 0x80) != 0;
                let is_end = (fu_header & 0x40) != 0;
                if is_start && is_end {
                    self.in_fragment = false;
                    self.fragment_buffer.clear();
                    return Err(PrintError::ProtocolError(
                        "invalid HEVC FU packet with both S and E bits set".to_owned(),
                    ));
                }
                let fu_type = fu_header & 0x3F;
                let reconstructed_hdr0 = (hdr0 & 0x81) | (fu_type << 1);
                let frag = &payload[3..];

                if is_start {
                    self.fragment_buffer.clear();
                    self.in_fragment = true;
                    let needed = 2usize.checked_add(frag.len()).ok_or_else(|| {
                        PrintError::ProtocolError("HEVC FU fragment length overflow".to_owned())
                    })?;
                    if needed > self.max_frame_bytes {
                        self.in_fragment = false;
                        return Err(PrintError::ProtocolError(format!(
                            "RTSPS HEVC FU fragment exceeds max_frame_bytes ({})",
                            self.max_frame_bytes
                        )));
                    }
                    self.fragment_buffer.push(reconstructed_hdr0);
                    self.fragment_buffer.push(hdr1);
                    self.fragment_buffer.extend_from_slice(frag);
                } else if self.in_fragment {
                    let next_len = self
                        .fragment_buffer
                        .len()
                        .checked_add(frag.len())
                        .ok_or_else(|| {
                            PrintError::ProtocolError(
                                "HEVC FU reassembly length overflow".to_owned(),
                            )
                        })?;
                    if next_len > self.max_frame_bytes {
                        self.in_fragment = false;
                        self.fragment_buffer.clear();
                        return Err(PrintError::ProtocolError(format!(
                            "RTSPS HEVC FU frame exceeds max_frame_bytes ({})",
                            self.max_frame_bytes
                        )));
                    }
                    self.fragment_buffer.extend_from_slice(frag);
                }

                if is_end && self.in_fragment {
                    let assembled = std::mem::take(&mut self.fragment_buffer);
                    self.in_fragment = false;
                    self.append_annex_b_nal(&assembled)?;
                }
            }
            _ => {}
        }

        if parsed.marker && !self.access_unit.is_empty() {
            completed.push(std::mem::take(&mut self.access_unit));
        }

        Ok(completed)
    }

    fn append_annex_b_nal(&mut self, nal: &[u8]) -> Result<(), PrintError> {
        if !self.pending_sprop_nalus.is_empty() {
            let sprops = std::mem::take(&mut self.pending_sprop_nalus);
            for sprop in sprops {
                self.push_bounded_nal(&sprop)?;
            }
        }
        self.push_bounded_nal(nal)
    }

    fn push_bounded_nal(&mut self, nal: &[u8]) -> Result<(), PrintError> {
        let added = ANNEX_B_START_CODE
            .len()
            .checked_add(nal.len())
            .and_then(|v| self.access_unit.len().checked_add(v))
            .ok_or_else(|| {
                PrintError::ProtocolError("RTSPS HEVC Annex-B length overflow".to_owned())
            })?;
        if added > self.max_frame_bytes {
            self.access_unit.clear();
            return Err(PrintError::ProtocolError(format!(
                "RTSPS HEVC Annex-B access unit exceeds max_frame_bytes ({})",
                self.max_frame_bytes
            )));
        }
        self.access_unit.extend_from_slice(&ANNEX_B_START_CODE);
        self.access_unit.extend_from_slice(nal);
        Ok(())
    }
}

pub(super) enum VideoDepacketizer {
    H264(H264RtpDepacketizer),
    Hevc(HevcRtpDepacketizer),
}

impl VideoDepacketizer {
    pub(super) fn new(
        codec: RtspsVideoCodec,
        max_frame_bytes: usize,
        sprop_nalus: Vec<Vec<u8>>,
    ) -> Self {
        match codec {
            RtspsVideoCodec::H264 => {
                Self::H264(H264RtpDepacketizer::new(max_frame_bytes, sprop_nalus))
            }
            RtspsVideoCodec::Hevc => {
                Self::Hevc(HevcRtpDepacketizer::new(max_frame_bytes, sprop_nalus))
            }
        }
    }

    pub(super) fn push_rtp_packet(
        &mut self,
        rtp_packet: &[u8],
    ) -> Result<Vec<Vec<u8>>, PrintError> {
        match self {
            Self::H264(inner) => inner.push_rtp_packet(rtp_packet),
            Self::Hevc(inner) => inner.push_rtp_packet(rtp_packet),
        }
    }
}
