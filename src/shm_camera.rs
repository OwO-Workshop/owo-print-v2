// SPDX-License-Identifier: Apache-2.0

//! `OWOR` 28-byte header + RGBA8 `ShmRegion` camera frame writer matching
//! `owo-core-v2/crates/owo-mux/src/print_view.rs` (`decode_owor_rgba8_frame`) and
//! `owo-core-v2/crates/owo-ctl/src/stream.rs` (`ShmSeqlockHeader`).

use std::fs::{self, DirBuilder, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex};

use tokio::sync::watch;

use crate::core::backend::CameraFrameStream;
use crate::core::domain::CameraFrameFormat;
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

/// Upper bound on a single `shm` mapping (`64 MiB`), matching `owo-ctl::MAX_SHM_BYTES`.
pub const MAX_SHM_BYTES: usize = 64 * 1024 * 1024;

static SHM_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Decoded `OWOR` RGBA8 camera frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OworRgba8Frame {
    pub width: u32,
    pub height: u32,
    pub timestamp_ms: u64,
    pub rgba: Vec<u8>,
}

fn encode_owor_header(
    width: u32,
    height: u32,
    timestamp_ms: u64,
    rgba_len: usize,
) -> Result<[u8; OWOR_HEADER_BYTES], PrintError> {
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
    if rgba_len != expected_bytes {
        return Err(PrintError::ProtocolError(format!(
            "OWOR RGBA8 payload length {rgba_len} does not match {width}x{height}x4 ({expected_bytes})"
        )));
    }

    let mut header = [0u8; OWOR_HEADER_BYTES];
    header[0..4].copy_from_slice(OWOR_MAGIC);
    header[4..8].copy_from_slice(&OWOR_VERSION.to_le_bytes());
    header[8..12].copy_from_slice(&width.to_le_bytes());
    header[12..16].copy_from_slice(&height.to_le_bytes());
    header[16..20].copy_from_slice(&OWOR_FORMAT_RGBA8.to_le_bytes());
    header[20..28].copy_from_slice(&timestamp_ms.to_le_bytes());
    Ok(header)
}

/// Encodes an RGBA8 frame with the canonical 28-byte little-endian `OWOR` header.
pub fn encode_owor_rgba8_frame(
    width: u32,
    height: u32,
    timestamp_ms: u64,
    rgba: &[u8],
) -> Result<Vec<u8>, PrintError> {
    let header = encode_owor_header(width, height, timestamp_ms, rgba.len())?;
    let mut buf = Vec::with_capacity(OWOR_HEADER_BYTES + rgba.len());
    buf.extend_from_slice(&header);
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

/// 16-byte aligned seqlock header matching `owo-ctl/src/stream.rs` (`ShmSeqlockHeader`).
#[repr(C, align(16))]
struct ShmSeqlockHeader {
    seq: AtomicU64,
    payload_len: AtomicU32,
    flags: AtomicU32,
}

const _: () = assert!(std::mem::size_of::<ShmSeqlockHeader>() == SHM_HEADER_BYTES);
const _: () = assert!(std::mem::align_of::<ShmSeqlockHeader>() == 16);

/// Unlinked `0600` `mmap`-backed seqlock `ShmRegion` writer for `OWOR` RGBA8 camera frames.
pub struct ShmCameraWriter {
    fd: OwnedFd,
    ptr: NonNull<u8>,
    total_len: usize,
    payload_capacity: usize,
    write_lock: Mutex<()>,
}

// SAFETY: `ShmCameraWriter` exclusively owns its `mmap` region and serializes all concurrent
// writes through `write_lock` while coordinating readers via the atomic seqlock header.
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
        if total_len > MAX_SHM_BYTES {
            return Err(PrintError::ProtocolError(format!(
                "SHM total size ({total_len} B) exceeds limit ({MAX_SHM_BYTES} B)"
            )));
        }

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
        fs::remove_file(&path)?;
        file.set_len(total_len as u64)?;

        let fd: OwnedFd = file.into();
        let writer = Self::mmap_rw(fd, total_len)?;
        let hdr = writer.header();
        hdr.seq.store(0, Ordering::Relaxed);
        hdr.payload_len.store(0, Ordering::Relaxed);
        hdr.flags.store(0, Ordering::Relaxed);
        fence(Ordering::Release);
        Ok(writer)
    }

    /// Validates an `owod`-allocated `SCM_RIGHTS` SHM file descriptor via `fstat(2)` and maps it
    /// read-write with the 16-byte `ShmSeqlockHeader` + `OWOR` payload layout.
    pub fn from_received_fd(fd: OwnedFd) -> Result<Self, PrintError> {
        let total_len = validate_shm_fd(fd.as_raw_fd())?;
        Self::mmap_rw(fd, total_len)
    }

    fn mmap_rw(fd: OwnedFd, total_len: usize) -> Result<Self, PrintError> {
        let payload_capacity = total_len.checked_sub(SHM_HEADER_BYTES).ok_or_else(|| {
            PrintError::ProtocolError("SHM mapping smaller than seqlock header".to_owned())
        })?;
        // SAFETY: `fd` is a verified regular file of at least `total_len` bytes.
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
            write_lock: Mutex::new(()),
        })
    }

    /// Returns the usable payload capacity in bytes (excluding the 16-byte seqlock header).
    #[must_use]
    pub const fn payload_capacity(&self) -> usize {
        self.payload_capacity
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

    /// Encodes and writes an `OWOR` RGBA8 frame directly into the seqlock `mmap` region
    /// without intermediate heap allocation, returning the new even `seq`.
    pub fn write_frame(
        &self,
        width: u32,
        height: u32,
        timestamp_ms: u64,
        rgba: &[u8],
    ) -> Result<u64, PrintError> {
        let header = encode_owor_header(width, height, timestamp_ms, rgba.len())?;
        let total_len = OWOR_HEADER_BYTES
            .checked_add(rgba.len())
            .ok_or_else(|| PrintError::ProtocolError("OWOR frame size overflow".to_owned()))?;
        if total_len > self.payload_capacity {
            return Err(PrintError::ProtocolError(format!(
                "OWOR frame ({total_len} B) exceeds SHM capacity ({} B)",
                self.payload_capacity
            )));
        }
        let payload_len = u32::try_from(total_len)
            .map_err(|_| PrintError::ProtocolError("OWOR frame length overflows u32".to_owned()))?;

        let _guard = self.write_lock.lock().map_err(|_| {
            PrintError::ProtocolError("SHM camera write lock poisoned".to_owned())
        })?;
        let Some((hdr_dst, px_dst)) = self.payload_atoms().split_at_checked(OWOR_HEADER_BYTES)
        else {
            return Err(PrintError::ProtocolError(
                "SHM payload capacity smaller than OWOR header".to_owned(),
            ));
        };

        let hdr = self.header();
        let prev = hdr.seq.load(Ordering::Relaxed);
        let odd = prev.wrapping_add(1) | 1;
        hdr.seq.store(odd, Ordering::Relaxed);
        fence(Ordering::Release);

        hdr.payload_len.store(payload_len, Ordering::Relaxed);
        hdr.flags.store(0, Ordering::Relaxed);
        for (slot, &byte) in hdr_dst.iter().zip(header.iter()) {
            slot.store(byte, Ordering::Relaxed);
        }
        for (slot, &byte) in px_dst.iter().zip(rgba.iter()) {
            slot.store(byte, Ordering::Relaxed);
        }
        fence(Ordering::Release);

        let even = odd.wrapping_add(1);
        hdr.seq.store(even, Ordering::Release);
        Ok(even)
    }

    /// Reads and decodes the latest committed `OWOR` RGBA8 frame from the seqlock region.
    #[must_use]
    pub fn read_latest_frame(&self) -> Option<OworRgba8Frame> {
        let hdr = self.header();
        let src = self.payload_atoms();
        for _ in 0..16 {
            let seq1 = hdr.seq.load(Ordering::Acquire);
            if seq1 == 0 || (seq1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            let len = hdr.payload_len.load(Ordering::Relaxed) as usize;
            if len < OWOR_HEADER_BYTES || len > src.len() {
                fence(Ordering::Acquire);
                if hdr.seq.load(Ordering::Relaxed) != seq1 {
                    std::hint::spin_loop();
                    continue;
                }
                return None;
            }
            let mut copy = Vec::with_capacity(len);
            for atom in &src[..len] {
                copy.push(atom.load(Ordering::Relaxed));
            }
            fence(Ordering::Acquire);
            let seq2 = hdr.seq.load(Ordering::Relaxed);
            if seq1 == seq2 {
                return decode_owor_rgba8_frame(&copy);
            }
            std::hint::spin_loop();
        }
        None
    }

    fn header(&self) -> &ShmSeqlockHeader {
        // SAFETY: `self.ptr` is page-aligned (`mmap`) and at least `SHM_HEADER_BYTES` bytes.
        unsafe { &*self.ptr.as_ptr().cast::<ShmSeqlockHeader>() }
    }

    fn payload_atoms(&self) -> &[AtomicU8] {
        // SAFETY: `self.ptr + SHM_HEADER_BYTES` is valid for `self.payload_capacity` bytes,
        // and `AtomicU8` has identical size and alignment (1) to `u8`.
        unsafe {
            std::slice::from_raw_parts(
                self.ptr.as_ptr().add(SHM_HEADER_BYTES).cast::<AtomicU8>(),
                self.payload_capacity,
            )
        }
    }
}

/// Validates an `SCM_RIGHTS` SHM file descriptor via `fstat(2)` (`S_IFREG`, unlinked,
/// owned by current euid, mode `0600`, and size within `SHM_HEADER_BYTES + OWOR_HEADER_BYTES..=MAX_SHM_BYTES`).
pub(crate) fn validate_shm_fd(fd: RawFd) -> Result<usize, PrintError> {
    // SAFETY: `libc::stat` is a plain C POD struct valid when zero-initialized.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `st` is valid writable storage for the duration of `fstat`.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(PrintError::Io(io::Error::last_os_error()));
    }

    let file_type = st.st_mode & libc::S_IFMT;
    if file_type != libc::S_IFREG {
        return Err(PrintError::ProtocolError(format!(
            "expected S_IFREG for received SHM FD, got mode {:#o}",
            st.st_mode
        )));
    }
    if st.st_nlink != 0 {
        return Err(PrintError::ProtocolError(format!(
            "received SHM FD must be unlinked (st_nlink == 0), got {}",
            st.st_nlink
        )));
    }
    // SAFETY: `geteuid()` is thread-safe and infallible.
    let expected_uid = unsafe { libc::geteuid() };
    if st.st_uid != expected_uid {
        return Err(PrintError::ProtocolError(format!(
            "received SHM FD uid {} does not match current euid {expected_uid}",
            st.st_uid
        )));
    }
    let perm = u32::from(st.st_mode) & 0o7777;
    if perm != 0o600 {
        return Err(PrintError::ProtocolError(format!(
            "received SHM FD mode must be 0600, got {perm:#o}"
        )));
    }

    let total_len = usize::try_from(st.st_size).map_err(|_| {
        PrintError::ProtocolError(format!("invalid negative SHM st_size {}", st.st_size))
    })?;
    let min_len = SHM_HEADER_BYTES + OWOR_HEADER_BYTES;
    if total_len < min_len {
        return Err(PrintError::ProtocolError(format!(
            "received SHM FD too small ({total_len} B; need >= {min_len} B)"
        )));
    }
    if total_len > MAX_SHM_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "received SHM FD size ({total_len} B) exceeds limit ({MAX_SHM_BYTES} B)"
        )));
    }
    Ok(total_len)
}

impl Drop for ShmCameraWriter {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.total_len` came from `libc::mmap`.
        unsafe {
            let _ = libc::munmap(self.ptr.as_ptr().cast(), self.total_len);
        }
    }
}

/// Pumps decoded RGBA8 frames from a `CameraFrameStream` into `writer` until `cancel` fires,
/// the stream ends, or a stream error occurs. Dropping `frames` on exit signals upstream
/// RTSPS teardown and `ffmpeg` termination.
pub async fn pump_camera_stream_to_shm(
    frames: CameraFrameStream,
    writer: Arc<ShmCameraWriter>,
    cancel: watch::Receiver<bool>,
) -> Result<u64, PrintError> {
    let start_seq = writer.seq();
    pump_camera_stream_to_shm_from_seq(frames, writer, cancel, start_seq).await
}

pub(crate) async fn pump_camera_stream_to_shm_from_seq(
    mut frames: CameraFrameStream,
    writer: Arc<ShmCameraWriter>,
    mut cancel: watch::Receiver<bool>,
    start_seq: u64,
) -> Result<u64, PrintError> {
    let mut logged_write_err = false;
    let total_written = || (writer.seq() / 2).saturating_sub(start_seq / 2);

    loop {
        if *cancel.borrow() {
            return Ok(total_written());
        }

        let next = tokio::select! {
            biased;
            res = cancel.wait_for(|&v| v) => {
                let _ = res;
                return Ok(total_written());
            }
            item = frames.recv() => item,
        };

        match next {
            None => return Ok(total_written()),
            Some(Err(err)) => return Err(err),
            Some(Ok(frame)) => {
                if frame.format != CameraFrameFormat::Rgba {
                    continue;
                }
                let (Some(width), Some(height)) = (frame.width, frame.height) else {
                    continue;
                };
                if let Err(err) =
                    writer.write_frame(width, height, frame.timestamp_ms, &frame.bytes)
                    && !logged_write_err
                {
                    eprintln!("owo-printd: SHM camera write skipped: {err}");
                    logged_write_err = true;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

    fn dup_fd(fd: BorrowedFd<'_>) -> Result<OwnedFd, PrintError> {
        // SAFETY: `F_DUPFD_CLOEXEC` duplicates an open fd with `FD_CLOEXEC` set atomically.
        let raw = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
        if raw < 0 {
            return Err(PrintError::Io(io::Error::last_os_error()));
        }
        // SAFETY: `raw` is a fresh fd returned by `fcntl`.
        Ok(unsafe { std::os::fd::FromRawFd::from_raw_fd(raw) })
    }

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

    #[test]
    fn from_received_fd_maps_unlinked_0600_shm_and_rejects_invalid_fds() -> Result<(), PrintError> {
        let dir = std::env::temp_dir().join(format!(
            "owo-printd-shm-recv-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let creator = ShmCameraWriter::create_in(&dir, 4096)?;
        let duped = dup_fd(creator.fd())?;
        let attached = ShmCameraWriter::from_received_fd(duped)?;
        assert_eq!(attached.payload_capacity(), 4096);

        let pixels = vec![0xAA, 0xBB, 0xCC, 0xFF];
        let seq = attached.write_frame(1, 1, 77_000, &pixels)?;
        assert_eq!(seq, 2);
        let seen = creator
            .read_latest_frame()
            .ok_or_else(|| PrintError::ProtocolError("creator read failed".to_owned()))?;
        assert_eq!(seen.width, 1);
        assert_eq!(seen.height, 1);
        assert_eq!(seen.timestamp_ms, 77_000);
        assert_eq!(seen.rgba, pixels);

        // Reject linked file (st_nlink > 0)
        let linked_path = dir.join("linked.shm");
        let linked = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&linked_path)?;
        linked.set_len(4096)?;
        assert!(ShmCameraWriter::from_received_fd(linked.into()).is_err());
        let _ = fs::remove_file(&linked_path);

        // Reject wrong mode (0644)
        let bad_mode_path = dir.join("badmode.shm");
        let bad_mode = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&bad_mode_path)?;
        let _ = fs::remove_file(&bad_mode_path);
        bad_mode.set_len(4096)?;
        assert!(ShmCameraWriter::from_received_fd(bad_mode.into()).is_err());

        // Reject undersized unlinked 0600 file
        let small_path = dir.join("small.shm");
        let small = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&small_path)?;
        let _ = fs::remove_file(&small_path);
        small.set_len((SHM_HEADER_BYTES + OWOR_HEADER_BYTES - 1) as u64)?;
        assert!(ShmCameraWriter::from_received_fd(small.into()).is_err());

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn write_frame_mutex_prevents_seqlock_corruption_under_concurrent_writers()
    -> Result<(), PrintError> {
        let dir = std::env::temp_dir().join(format!(
            "owo-printd-shm-mutex-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let width = 32u32;
        let height = 16u32;
        let frame_bytes = (width as usize) * (height as usize) * 4;
        let writer = Arc::new(ShmCameraWriter::create_in(
            &dir,
            OWOR_HEADER_BYTES + frame_bytes,
        )?);
        let stop = Arc::new(AtomicBool::new(false));

        let reader_writer = Arc::clone(&writer);
        let reader_stop = Arc::clone(&stop);
        let reader = std::thread::spawn(move || -> Result<usize, String> {
            let mut reads = 0usize;
            while !reader_stop.load(Ordering::Acquire) {
                if let Some(frame) = reader_writer.read_latest_frame() {
                    if frame.width != width || frame.height != height {
                        return Err(format!("corrupt dims {}x{}", frame.width, frame.height));
                    }
                    let Some(&first) = frame.rgba.first() else {
                        return Err("empty rgba frame".to_owned());
                    };
                    if frame.rgba.iter().any(|&b| b != first) {
                        return Err("torn frame observed across concurrent writers".to_owned());
                    }
                    reads += 1;
                }
            }
            Ok(reads)
        });

        let mut handles = Vec::new();
        for tid in 0u8..4 {
            let w = Arc::clone(&writer);
            handles.push(std::thread::spawn(move || -> Result<(), PrintError> {
                let fill = 0x10u8.wrapping_add(tid.wrapping_mul(0x33));
                let buf = vec![fill; frame_bytes];
                for i in 0u64..150 {
                    let seq = w.write_frame(width, height, i, &buf)?;
                    if seq == 0 || (seq & 1) != 0 {
                        return Err(PrintError::ProtocolError(format!(
                            "write_frame returned non-even seq {seq}"
                        )));
                    }
                }
                Ok(())
            }));
        }

        for h in handles {
            let res = h
                .join()
                .map_err(|_| PrintError::ProtocolError("writer thread panicked".to_owned()))?;
            res?;
        }
        stop.store(true, Ordering::Release);
        let read_res = reader
            .join()
            .map_err(|_| PrintError::ProtocolError("reader thread panicked".to_owned()))?;
        let _reads = read_res.map_err(PrintError::ProtocolError)?;

        // 4 threads * 150 writes = 600 committed frames => final seq == 1200 (never lost an update).
        assert_eq!(writer.seq(), 4 * 150 * 2);
        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[test]
    fn direct_write_frame_matches_encoded_owor_bytes_and_rejects_invalid_inputs()
    -> Result<(), PrintError> {
        let dir = std::env::temp_dir().join(format!(
            "owo-printd-shm-direct-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let width = 4u32;
        let height = 3u32;
        let rgba: Vec<u8> = (0u8..48).collect();
        let expected = encode_owor_rgba8_frame(width, height, 1_700_000_042, &rgba)?;

        let writer = ShmCameraWriter::create_in(&dir, expected.len())?;
        let seq = writer.write_frame(width, height, 1_700_000_042, &rgba)?;
        assert_eq!(seq, 2);

        let raw_payload: Vec<u8> = writer.payload_atoms()[..expected.len()]
            .iter()
            .map(|a| a.load(Ordering::Acquire))
            .collect();
        assert_eq!(raw_payload, expected);

        // Validation errors must fail before touching seqlock sequence.
        assert!(writer.write_frame(0, height, 1, &rgba).is_err());
        assert!(writer.write_frame(width, height, 1, &rgba[..4]).is_err());
        assert!(
            writer
                .write_frame(width + 1, height, 1, &[0u8; 60])
                .is_err()
        );
        assert_eq!(writer.seq(), 2);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }

    #[tokio::test]
    async fn pump_camera_stream_to_shm_counts_direct_shm_writes_and_stops_on_cancel()
    -> Result<(), PrintError> {
        let dir = std::env::temp_dir().join(format!(
            "owo-printd-shm-direct-pump-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let writer = Arc::new(ShmCameraWriter::create_in(&dir, 4096)?);
        let start_seq = writer.seq();

        // Simulate a direct-SHM decoder writing frames before and during pump execution without
        // sending Ok(CameraFrame) items over the channel.
        writer.write_frame(2, 1, 10, &[1u8; 8])?;
        let (_tx, rx) = tokio::sync::mpsc::channel(2);
        let (cancel_tx, cancel_rx) = watch::channel(false);

        let pump = tokio::spawn(pump_camera_stream_to_shm_from_seq(
            rx,
            Arc::clone(&writer),
            cancel_rx,
            start_seq,
        ));
        writer.write_frame(2, 1, 20, &[2u8; 8])?;
        writer.write_frame(2, 1, 30, &[3u8; 8])?;
        cancel_tx.send_replace(true);

        let written = pump
            .await
            .map_err(|err| PrintError::ProtocolError(format!("pump join failed: {err}")))??;
        assert_eq!(written, 3);

        let _ = fs::remove_dir_all(&dir);
        Ok(())
    }
}
