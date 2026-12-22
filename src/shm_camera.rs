// SPDX-License-Identifier: Apache-2.0

//! `OWOR` 28-byte header + RGBA8 `ShmRegion` camera frame writer matching
//! `owo-core-v2/crates/owo-mux/src/print_view.rs` (`decode_owor_rgba8_frame`) and
//! `owo-core-v2/crates/owo-ctl/src/stream.rs` (`ShmSeqlockHeader`).

use std::fs::{self, DirBuilder, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};

use crate::core::error::PrintError;

/// Canonical `OWOR` raw RGBA8 SHM frame magic header (`4` bytes).
pub const OWOR_MAGIC: &[u8; 4] = b"OWOR";

/// `OWOR` format version (`1`).
pub const OWOR_VERSION: u32 = 1;

/// `OWOR` pixel format code for RGBA8 (`1`).
pub const OWOR_FORMAT_RGBA8: u32 = 1;

/// Fixed `OWOR` raw RGBA8 SHM frame header size in bytes.
///
/// Layout (little-endian):
/// - `0..4`:   magic (`b"OWOR"`)
/// - `4..8`:   version (`u32`, `1`)
/// - `8..12`:  width (`u32`, `1..=MAX_OWOR_DIM`)
/// - `12..16`: height (`u32`, `1..=MAX_OWOR_DIM`)
/// - `16..20`: format (`u32`, `1` = RGBA8)
/// - `20..28`: timestamp_ms / seq (`u64`)
pub const OWOR_HEADER_BYTES: usize = 28;

/// Maximum supported texture dimension matching `owo-mux`.
pub const MAX_OWOR_DIM: u32 = 8_192;

/// Maximum RGBA8 framebuffer size (`32 MiB`) matching `owo-mux`.
pub const MAX_OWOR_FRAMEBUFFER_BYTES: usize = 32 * 1024 * 1024;

/// Exact byte size of the `owo-ctl` v2 `ShmSeqlockHeader`.
pub const SHM_HEADER_BYTES: usize = 16;

static SHM_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Decoded `OWOR` RGBA8 camera frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OworRgba8Frame {
    pub width: u32,
    pub height: u32,
    pub timestamp_ms: u64,
    pub rgba: Vec<u8>,
}

/// Encodes an RGBA8 frame with the canonical 28-byte little-endian `OWOR` header.
pub fn encode_owor_rgba8_frame(
    width: u32,
    height: u32,
    timestamp_ms: u64,
    rgba: &[u8],
) -> Result<Vec<u8>, PrintError> {
    if width == 0 || height == 0 || width > MAX_OWOR_DIM || height > MAX_OWOR_DIM {
        return Err(PrintError::ProtocolError(format!(
            "invalid OWOR frame dimensions {width}x{height}"
        )));
    }
    let expected_bytes = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| PrintError::ProtocolError("OWOR frame size overflow".to_owned()))?;
    if expected_bytes > MAX_OWOR_FRAMEBUFFER_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "OWOR frame size {expected_bytes} exceeds limit {MAX_OWOR_FRAMEBUFFER_BYTES}"
        )));
    }
    if rgba.len() != expected_bytes {
        return Err(PrintError::ProtocolError(format!(
            "OWOR RGBA8 payload length {} does not match {width}x{height}x4 ({expected_bytes})",
            rgba.len()
        )));
    }

    let mut buf = Vec::with_capacity(OWOR_HEADER_BYTES + expected_bytes);
    buf.extend_from_slice(OWOR_MAGIC);
    buf.extend_from_slice(&OWOR_VERSION.to_le_bytes());
    buf.extend_from_slice(&width.to_le_bytes());
    buf.extend_from_slice(&height.to_le_bytes());
    buf.extend_from_slice(&OWOR_FORMAT_RGBA8.to_le_bytes());
    buf.extend_from_slice(&timestamp_ms.to_le_bytes());
    buf.extend_from_slice(rgba);
    Ok(buf)
}

/// Decodes a raw `OWOR` RGBA8 frame (`28`-byte header + `width * height * 4` bytes).
#[must_use]
pub fn decode_owor_rgba8_frame(bytes: &[u8]) -> Option<OworRgba8Frame> {
    if bytes.len() < OWOR_HEADER_BYTES {
        return None;
    }
    if &bytes[0..4] != OWOR_MAGIC {
        return None;
    }
    let version = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
    if version != OWOR_VERSION {
        return None;
    }
    let width = u32::from_le_bytes(bytes[8..12].try_into().ok()?);
    let height = u32::from_le_bytes(bytes[12..16].try_into().ok()?);
    let format = u32::from_le_bytes(bytes[16..20].try_into().ok()?);
    if format > 1 {
        return None;
    }
    if width == 0 || height == 0 || width > MAX_OWOR_DIM || height > MAX_OWOR_DIM {
        return None;
    }
    let pixel_bytes = (width as usize)
        .checked_mul(height as usize)?
        .checked_mul(4)?;
    if pixel_bytes > MAX_OWOR_FRAMEBUFFER_BYTES {
        return None;
    }
    let expected_len = OWOR_HEADER_BYTES.checked_add(pixel_bytes)?;
    if bytes.len() != expected_len {
        return None;
    }
    let timestamp_ms = u64::from_le_bytes(bytes[20..28].try_into().ok()?);
    Some(OworRgba8Frame {
        width,
        height,
        timestamp_ms,
        rgba: bytes[OWOR_HEADER_BYTES..].to_vec(),
    })
}

/// 16-byte seqlock header matching `owo-ctl/src/stream.rs` (`ShmSeqlockHeader`).
#[repr(C)]
struct ShmSeqlockHeader {
    seq: AtomicU64,
    payload_len: AtomicU32,
    flags: AtomicU32,
}

const _: () = assert!(std::mem::size_of::<ShmSeqlockHeader>() == SHM_HEADER_BYTES);

/// Unlinked `0600` `mmap`-backed seqlock `ShmRegion` writer for `OWOR` RGBA8 camera frames.
pub struct ShmCameraWriter {
    fd: OwnedFd,
    ptr: NonNull<u8>,
    total_len: usize,
    payload_capacity: usize,
}

// SAFETY: `ShmCameraWriter` exclusively owns its `mmap` region and coordinates reads/writes
// via the atomic seqlock header.
unsafe impl Send for ShmCameraWriter {}
unsafe impl Sync for ShmCameraWriter {}

impl ShmCameraWriter {
    /// Creates an unlinked `0600` shared-memory region inside `dir` with `payload_capacity` bytes.
    pub fn create_in(dir: &Path, payload_capacity: usize) -> Result<Self, PrintError> {
        if payload_capacity < OWOR_HEADER_BYTES {
            return Err(PrintError::ProtocolError(
                "SHM payload capacity must be >= OWOR_HEADER_BYTES".to_owned(),
            ));
        }
        let total_len = SHM_HEADER_BYTES
            .checked_add(payload_capacity)
            .ok_or_else(|| PrintError::ProtocolError("SHM total size overflow".to_owned()))?;

        if !dir.exists() {
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)?;
        }

        let seq = SHM_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!("owo-print-cam-{}-{seq}.shm", std::process::id()));
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)?;
        // Immediately unlink so the SHM file is anonymous and cleaned up on close.
        let _ = fs::remove_file(&path);
        file.set_len(total_len as u64)?;

        let fd: OwnedFd = file.into();
        // SAFETY: `fd` is a valid regular file sized to `total_len`; `MAP_SHARED` maps it cleanly.
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                total_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(PrintError::Io(io::Error::last_os_error()));
        }
        let ptr = NonNull::new(mapped.cast::<u8>())
            .ok_or_else(|| PrintError::ProtocolError("mmap returned null pointer".to_owned()))?;

        Ok(Self {
            fd,
            ptr,
            total_len,
            payload_capacity,
        })
    }

    /// Returns the underlying file descriptor (suitable for `SCM_RIGHTS` handoff).
    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        // SAFETY: `self.fd` is owned for the lifetime of `self`.
        unsafe { BorrowedFd::borrow_raw(self.fd.as_raw_fd()) }
    }

    /// Returns the current seqlock sequence number.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.header().seq.load(Ordering::Acquire)
    }

    /// Encodes and writes an `OWOR` RGBA8 frame into the seqlock region, returning the new even `seq`.
    pub fn write_frame(
        &self,
        width: u32,
        height: u32,
        timestamp_ms: u64,
        rgba: &[u8],
    ) -> Result<u64, PrintError> {
        let encoded = encode_owor_rgba8_frame(width, height, timestamp_ms, rgba)?;
        if encoded.len() > self.payload_capacity {
            return Err(PrintError::ProtocolError(format!(
                "OWOR frame ({} B) exceeds SHM capacity ({} B)",
                encoded.len(),
                self.payload_capacity
            )));
        }
        let payload_len = u32::try_from(encoded.len())
            .map_err(|_| PrintError::ProtocolError("OWOR frame length overflows u32".to_owned()))?;

        let hdr = self.header();
        let prev = hdr.seq.load(Ordering::Relaxed);
        let odd = prev.wrapping_add(1) | 1;
        hdr.seq.store(odd, Ordering::Release);
        fence(Ordering::Release);

        // SAFETY: `encoded.len() <= self.payload_capacity` and region has `SHM_HEADER_BYTES + payload_capacity` bytes.
        unsafe {
            let dst = self.ptr.as_ptr().add(SHM_HEADER_BYTES);
            ptr::copy_nonoverlapping(encoded.as_ptr(), dst, encoded.len());
        }
        hdr.payload_len.store(payload_len, Ordering::Release);
        hdr.flags.store(0, Ordering::Release);
        fence(Ordering::Release);

        let even = odd.wrapping_add(1);
        hdr.seq.store(even, Ordering::Release);
        Ok(even)
    }

    /// Reads and decodes the latest committed `OWOR` RGBA8 frame from the seqlock region.
    #[must_use]
    pub fn read_latest_frame(&self) -> Option<OworRgba8Frame> {
        let hdr = self.header();
        for _ in 0..16 {
            let seq1 = hdr.seq.load(Ordering::Acquire);
            if seq1 == 0 || (seq1 & 1) != 0 {
                continue;
            }
            let len = hdr.payload_len.load(Ordering::Acquire) as usize;
            if len < OWOR_HEADER_BYTES || len > self.payload_capacity {
                return None;
            }
            let mut copy = vec![0u8; len];
            // SAFETY: `len <= self.payload_capacity` and region is valid for `self.total_len`.
            unsafe {
                let src = self.ptr.as_ptr().add(SHM_HEADER_BYTES);
                ptr::copy_nonoverlapping(src, copy.as_mut_ptr(), len);
            }
            fence(Ordering::Acquire);
            let seq2 = hdr.seq.load(Ordering::Acquire);
            if seq1 == seq2 {
                return decode_owor_rgba8_frame(&copy);
            }
        }
        None
    }

    fn header(&self) -> &ShmSeqlockHeader {
        // SAFETY: `self.ptr` is page-aligned (`mmap`) and at least `SHM_HEADER_BYTES` bytes.
        unsafe { &*self.ptr.as_ptr().cast::<ShmSeqlockHeader>() }
    }
}

impl Drop for ShmCameraWriter {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.total_len` came from `libc::mmap`.
        unsafe {
            let _ = libc::munmap(self.ptr.as_ptr().cast(), self.total_len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owor_rgba8_frame_round_trips_and_writes_through_shm_seqlock() -> Result<(), PrintError> {
        let pixels = vec![0x11, 0x22, 0x33, 0xFF, 0x44, 0x55, 0x66, 0xFF];
        let encoded = encode_owor_rgba8_frame(2, 1, 987_654, &pixels)?;
        assert_eq!(encoded.len(), OWOR_HEADER_BYTES + pixels.len());
        assert_eq!(&encoded[0..4], OWOR_MAGIC);

        let decoded = decode_owor_rgba8_frame(&encoded)
            .ok_or_else(|| PrintError::ProtocolError("decode failed".to_owned()))?;
        assert_eq!(decoded.width, 2);
        assert_eq!(decoded.height, 1);
        assert_eq!(decoded.timestamp_ms, 987_654);
        assert_eq!(decoded.rgba, pixels);

        let dir = std::env::temp_dir().join(format!("owo-printd-shm-test-{}", std::process::id()));
        let writer = ShmCameraWriter::create_in(&dir, 4096)?;
        let seq = writer.write_frame(2, 1, 42_000, &pixels)?;
        assert_eq!(seq, 2);
        let from_shm = writer
            .read_latest_frame()
            .ok_or_else(|| PrintError::ProtocolError("shm read failed".to_owned()))?;
        assert_eq!(from_shm.width, 2);
        assert_eq!(from_shm.height, 1);
        assert_eq!(from_shm.timestamp_ms, 42_000);
        assert_eq!(from_shm.rgba, pixels);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
