// SPDX-License-Identifier: Apache-2.0

//! `OWOR` 28-byte LE RGBA8 `ShmRegion` camera frame writer backed by `owo_ctl::stream::ShmRegion`
//! (TOCTOU-free `O_DIRECTORY | O_NOFOLLOW` + `openat`/`unlinkat` + `write_slot_vectored`) and
//! `owo_ctl::owor`.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::Arc;

use owo_ctl::error::CtlError;
use owo_ctl::stream::ShmRegion;
use tokio::sync::watch;

use crate::core::backend::CameraFrameStream;
use crate::core::domain::CameraFrameFormat;
use crate::core::error::PrintError;

pub use owo_ctl::owor::{
    MAX_OWOR_DIM, MAX_OWOR_FRAMEBUFFER_BYTES, OWOR_FORMAT_RGBA8, OWOR_HEADER_BYTES, OWOR_MAGIC,
    OWOR_VERSION, decode_owor_rgba8_frame, encode_owor_header, encode_owor_rgba8_frame,
};
pub use owo_ctl::stream::{MAX_SHM_BYTES, SHM_HEADER_BYTES};

/// Owned decoded `OWOR` RGBA8 camera frame read from shared memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OworRgba8Frame {
    pub width: u32,
    pub height: u32,
    pub timestamp_ms: u64,
    pub rgba: Vec<u8>,
}

fn ctl_to_print_err(err: CtlError) -> PrintError {
    match err {
        CtlError::Io { source, .. } => PrintError::Io(source),
        other => PrintError::ProtocolError(other.to_string()),
    }
}

/// Unlinked `0600` `mmap`-backed seqlock `ShmRegion` writer for `OWOR` RGBA8 camera frames.
pub struct ShmCameraWriter {
    region: ShmRegion,
    fd: OwnedFd,
}

impl ShmCameraWriter {
    /// Creates an unlinked `0600` shared-memory region inside pinned `0700` `dir` with
    /// `payload_capacity` bytes using `owo_ctl::ShmRegion::create_unlinked`.
    pub fn create_in(dir: &Path, payload_capacity: usize) -> Result<Self, PrintError> {
        if payload_capacity < OWOR_HEADER_BYTES {
            return Err(PrintError::ProtocolError(
                "SHM payload capacity must be >= OWOR_HEADER_BYTES".to_owned(),
            ));
        }
        owo_ctl::ensure_socket_dir(dir).map_err(ctl_to_print_err)?;
        let (region, fd) =
            ShmRegion::create_unlinked(dir, payload_capacity).map_err(ctl_to_print_err)?;
        Ok(Self { region, fd })
    }

    /// Validates an `owod`-allocated `SCM_RIGHTS` SHM file descriptor via `fstat(2)` and maps it
    /// read-write with the 16-byte `ShmSeqlockHeader` + `OWOR` payload layout.
    pub fn from_received_fd(fd: OwnedFd) -> Result<Self, PrintError> {
        let region = ShmRegion::map_from_fd(&fd, true).map_err(ctl_to_print_err)?;
        if region.capacity() < OWOR_HEADER_BYTES {
            return Err(PrintError::ProtocolError(format!(
                "received SHM FD payload capacity too small ({} B; need >= {OWOR_HEADER_BYTES} B)",
                region.capacity()
            )));
        }
        Ok(Self { region, fd })
    }

    /// Returns the usable payload capacity in bytes (excluding the 16-byte seqlock header).
    #[must_use]
    pub const fn payload_capacity(&self) -> usize {
        self.region.capacity()
    }

    /// Returns the underlying file descriptor (suitable for `SCM_RIGHTS` handoff).
    #[must_use]
    pub fn fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }

    /// Returns the current seqlock sequence number.
    #[must_use]
    pub fn seq(&self) -> u64 {
        self.region.seq()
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
        let header = encode_owor_header(width, height, timestamp_ms, rgba.len())
            .map_err(ctl_to_print_err)?;
        self.region
            .write_slot_vectored(&[&header, rgba], 0)
            .map_err(ctl_to_print_err)
    }

    /// Reads and decodes the latest committed `OWOR` RGBA8 frame from the seqlock region.
    #[must_use]
    pub fn read_latest_frame(&self) -> Option<OworRgba8Frame> {
        let mut buf = Vec::new();
        let (seq, _flags) = self.region.read_slot(&mut buf, 16).ok()?;
        if seq == 0 {
            return None;
        }
        let (width, height, timestamp_ms) = {
            let decoded = decode_owor_rgba8_frame(&buf).ok()?;
            (decoded.width, decoded.height, decoded.timestamp_ms)
        };
        buf.drain(..OWOR_HEADER_BYTES);
        Some(OworRgba8Frame {
            width,
            height,
            timestamp_ms,
            rgba: buf,
        })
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
    use std::fs::{self, OpenOptions};
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
    use std::sync::atomic::{AtomicBool, Ordering};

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
        let encoded = encode_owor_rgba8_frame(2, 1, 987_654, &pixels).map_err(ctl_to_print_err)?;
        assert_eq!(encoded.len(), OWOR_HEADER_BYTES + pixels.len());
        assert_eq!(&encoded[0..4], OWOR_MAGIC);

        let decoded = decode_owor_rgba8_frame(&encoded).map_err(ctl_to_print_err)?;
        assert_eq!(decoded.width, 2);
        assert_eq!(decoded.height, 1);
        assert_eq!(decoded.timestamp_ms, 987_654);
        assert_eq!(decoded.rgba, pixels.as_slice());

        let dir = std::env::temp_dir().join(format!("owo-printd-shm-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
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
    fn create_in_refuses_symlink_and_group_world_writable_dirs() -> Result<(), PrintError> {
        let base = std::env::temp_dir().join(format!(
            "owo-printd-shm-dir-sec-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base)?;

        // 1. Refuse symlink directory.
        let real_dir = base.join("real");
        fs::create_dir_all(&real_dir)?;
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700))?;
        let sym_dir = base.join("sym");
        symlink(&real_dir, &sym_dir)?;
        assert!(ShmCameraWriter::create_in(&sym_dir, 4096).is_err());

        // 2. Refuse group/world-writable directory (0777).
        let writable_dir = base.join("writable");
        fs::create_dir_all(&writable_dir)?;
        fs::set_permissions(&writable_dir, fs::Permissions::from_mode(0o777))?;
        assert!(ShmCameraWriter::create_in(&writable_dir, 4096).is_err());

        let _ = fs::remove_dir_all(&base);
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

        // Reject wrong mode (0644); apply via fchmod (`set_permissions`) so concurrent
        // `ensure_socket_dir` umask(0o077) in parallel tests cannot mask 0o644 down to 0o600.
        let bad_mode_path = dir.join("badmode.shm");
        let bad_mode = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&bad_mode_path)?;
        bad_mode.set_permissions(fs::Permissions::from_mode(0o644))?;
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
        let expected =
            encode_owor_rgba8_frame(width, height, 1_700_000_042, &rgba).map_err(ctl_to_print_err)?;

        let writer = ShmCameraWriter::create_in(&dir, expected.len())?;
        let seq = writer.write_frame(width, height, 1_700_000_042, &rgba)?;
        assert_eq!(seq, 2);

        let mut raw_payload = Vec::new();
        let (read_seq, _flags) = writer
            .region
            .read_slot(&mut raw_payload, 16)
            .map_err(ctl_to_print_err)?;
        assert_eq!(read_seq, 2);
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
