// SPDX-License-Identifier: Apache-2.0

//! Pure pre-flight `.gcode.3mf` ZIP structural validation, FTP remote path sanitization,
//! and `UploadTarget` -> Bambu MQTT `project_file` URI mapping.

use std::fs::File;
use std::io::{Cursor, Read, Seek, SeekFrom};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use crate::core::{PrintError, UploadTarget};

const ZIP_LOCAL_HEADER_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
const ZIP_CENTRAL_DIR_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
const ZIP_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const ZIP_EOCD_MIN_LEN: usize = 22;
const ZIP_CD_HEADER_LEN: usize = 46;
const ZIP_LOCAL_HEADER_LEN: usize = 30;
const EOCD_OFF_DISK_NUM: usize = 4;
const EOCD_OFF_CD_DISK: usize = 6;
const EOCD_OFF_TOTAL_ENTRIES: usize = 10;
const EOCD_OFF_CD_SIZE: usize = 12;
const EOCD_OFF_CD_OFFSET: usize = 16;
const EOCD_OFF_COMMENT_LEN: usize = 20;
const CD_OFF_NAME_LEN: usize = 28;
const CD_OFF_EXTRA_LEN: usize = 30;
const CD_OFF_COMMENT_LEN: usize = 32;
const CD_OFF_LOCAL_HEADER_OFFSET: usize = 42;
const LOCAL_OFF_NAME_LEN: usize = 26;
const MAX_EOCD_SEARCH_BYTES: u64 = (ZIP_EOCD_MIN_LEN as u64) + u16::MAX as u64;
const MAX_ZIP_CENTRAL_DIR_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ZIP_ENTRIES: u64 = 65_534;
pub const MAX_REMOTE_SEGMENT_LEN: usize = 255;
const ZIP64_SENTINEL_U16: u16 = u16::MAX;
const ZIP64_SENTINEL_U32: u32 = u32::MAX;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedUploadTarget {
    pub remote_dir: Option<String>,
    pub remote_filename: String,
    pub remote_path: String,
    pub project_url: String,
}

impl ResolvedUploadTarget {
    #[must_use]
    pub fn sd_card_file_url(&self) -> String {
        let rel = self
            .remote_path
            .strip_prefix('/')
            .unwrap_or(&self.remote_path);
        format!("file:///mnt/sdcard/{rel}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Validated3mfMeta {
    pub file_size: u64,
    pub plate_entry: String,
}

pub fn sanitize_remote_filename(filename: &str) -> Result<&str, PrintError> {
    if filename.is_empty() || filename.trim() != filename {
        return Err(PrintError::ProtocolError(
            "remote filename must not be empty or contain surrounding whitespace".to_owned(),
        ));
    }
    if filename.len() > MAX_REMOTE_SEGMENT_LEN {
        return Err(PrintError::ProtocolError(format!(
            "remote filename exceeds maximum length of {MAX_REMOTE_SEGMENT_LEN} bytes"
        )));
    }
    if filename.bytes().any(|b| b.is_ascii_control()) {
        return Err(PrintError::ProtocolError(
            "remote filename must not contain NUL, CR, LF, or control characters".to_owned(),
        ));
    }
    if filename.contains('/') || filename.contains('\\') {
        return Err(PrintError::ProtocolError(
            "remote filename must not contain path separators ('/' or '\\')".to_owned(),
        ));
    }
    if filename == "." || filename.contains("..") {
        return Err(PrintError::ProtocolError(
            "remote filename must not contain parent directory traversal ('..')".to_owned(),
        ));
    }
    Ok(filename)
}

pub fn sanitize_remote_dir(dir: Option<&str>) -> Result<Option<String>, PrintError> {
    let Some(raw) = dir else {
        return Ok(None);
    };
    if raw.is_empty() || raw.trim() != raw {
        return Err(PrintError::ProtocolError(
            "remote directory must not be empty or contain surrounding whitespace".to_owned(),
        ));
    }
    if raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(PrintError::ProtocolError(
            "remote directory must not contain NUL, CR, LF, or control characters".to_owned(),
        ));
    }
    if raw.contains('\\') {
        return Err(PrintError::ProtocolError(
            "remote directory must not contain backslashes".to_owned(),
        ));
    }

    let stripped = raw.strip_prefix('/').unwrap_or(raw);
    if stripped.is_empty() {
        return Err(PrintError::ProtocolError(
            "remote directory must name a directory or be omitted (None for root)".to_owned(),
        ));
    }

    let mut normalized_segments = Vec::new();
    for segment in stripped.split('/') {
        if segment.is_empty()
            || segment.trim() != segment
            || segment == "."
            || segment.contains("..")
            || segment.len() > MAX_REMOTE_SEGMENT_LEN
        {
            return Err(PrintError::ProtocolError(format!(
                "remote directory contains invalid path segment: '{segment}'"
            )));
        }
        normalized_segments.push(segment);
    }

    Ok(Some(normalized_segments.join("/")))
}

pub fn resolve_upload_paths(target: &UploadTarget) -> Result<ResolvedUploadTarget, PrintError> {
    let filename = sanitize_remote_filename(&target.remote_filename)?.to_owned();
    let dir = sanitize_remote_dir(target.remote_dir.as_deref())?;

    let (remote_path, project_url) = match &dir {
        Some(clean_dir) => (
            format!("/{clean_dir}/{filename}"),
            format!("ftp:///{clean_dir}/{filename}"),
        ),
        None => (format!("/{filename}"), format!("ftp:///{filename}")),
    };

    Ok(ResolvedUploadTarget {
        remote_dir: dir,
        remote_filename: filename,
        remote_path,
        project_url,
    })
}

pub fn validate_3mf_bytes(data: &[u8], plate_index: u32) -> Result<Validated3mfMeta, PrintError> {
    let file_size = u64::try_from(data.len())
        .map_err(|_| PrintError::ProtocolError("3MF archive size overflows u64".to_owned()))?;
    let mut cursor = Cursor::new(data);
    validate_3mf_reader(&mut cursor, file_size, plate_index)
}

pub fn validate_3mf_file(path: &Path, plate_index: u32) -> Result<Validated3mfMeta, PrintError> {
    validate_open_3mf_file(open_3mf_file(path)?, plate_index).map(|(_file, meta)| meta)
}

pub(crate) fn open_3mf_file(path: &Path) -> Result<File, PrintError> {
    if path.as_os_str().is_empty() {
        return Err(PrintError::ProtocolError(
            "local 3MF path must not be empty".to_owned(),
        ));
    }
    if path
        .components()
        .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(PrintError::ProtocolError(
            "local 3MF path must not contain parent directory traversal ('..')".to_owned(),
        ));
    }

    let symlink_meta = std::fs::symlink_metadata(path)
        .map_err(|err| PrintError::ProtocolError(format!("cannot stat local 3MF file: {err}")))?;
    if symlink_meta.file_type().is_symlink() || !symlink_meta.is_file() {
        return Err(PrintError::ProtocolError(
            "local 3MF path must be a regular non-symlink file".to_owned(),
        ));
    }

    let file = File::open(path)?;
    let opened_meta = file.metadata()?;
    #[cfg(unix)]
    if symlink_meta.dev() != opened_meta.dev() || symlink_meta.ino() != opened_meta.ino() {
        return Err(PrintError::ProtocolError(
            "local 3MF file changed while opening (TOCTOU symlink guard)".to_owned(),
        ));
    }
    Ok(file)
}

pub(crate) fn validate_open_3mf_file(
    mut file: File,
    plate_index: u32,
) -> Result<(File, Validated3mfMeta), PrintError> {
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(PrintError::ProtocolError(
            "local 3MF must be a regular file".to_owned(),
        ));
    }
    let meta = validate_3mf_reader(&mut file, opened_meta.len(), plate_index)?;
    file.seek(SeekFrom::Start(0))?;
    Ok((file, meta))
}

struct CentralDirectoryLocator {
    entry_count: u64,
    central_dir_size: u64,
    central_dir_offset: u64,
}

fn validate_3mf_reader<R: Read + Seek>(
    reader: &mut R,
    file_size: u64,
    plate_index: u32,
) -> Result<Validated3mfMeta, PrintError> {
    if plate_index == 0 {
        return Err(PrintError::ProtocolError(
            "3MF plate_index must be 1-based (>= 1)".to_owned(),
        ));
    }

    let min_zip_len = u64::try_from(ZIP_LOCAL_HEADER_LEN + ZIP_EOCD_MIN_LEN)
        .map_err(|_| PrintError::ProtocolError("ZIP constant overflow".to_owned()))?;
    if file_size < min_zip_len {
        return Err(PrintError::ProtocolError(
            "3MF file is too small to be a valid ZIP archive".to_owned(),
        ));
    }

    reader.seek(SeekFrom::Start(0))?;
    let mut magic = [0u8; 4];
    reader.read_exact(&mut magic)?;
    if magic != ZIP_LOCAL_HEADER_SIG {
        return Err(PrintError::ProtocolError(
            "3MF file does not begin with a valid ZIP local header signature (PK\\x03\\x04)"
                .to_owned(),
        ));
    }

    let central_dir = locate_central_directory(reader, file_size)?;
    if central_dir.entry_count == 0 || central_dir.entry_count > MAX_ZIP_ENTRIES {
        return Err(PrintError::ProtocolError(format!(
            "3MF ZIP entry count ({}) out of supported range 1..={MAX_ZIP_ENTRIES}",
            central_dir.entry_count
        )));
    }
    if central_dir.central_dir_size > MAX_ZIP_CENTRAL_DIR_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "3MF ZIP central directory ({} bytes) exceeds maximum of {MAX_ZIP_CENTRAL_DIR_BYTES} bytes",
            central_dir.central_dir_size
        )));
    }
    let central_dir_end = central_dir
        .central_dir_offset
        .checked_add(central_dir.central_dir_size)
        .ok_or_else(|| {
            PrintError::ProtocolError("3MF ZIP central directory offset overflows u64".to_owned())
        })?;
    if central_dir_end > file_size {
        return Err(PrintError::ProtocolError(
            "3MF ZIP central directory extends past end of file".to_owned(),
        ));
    }

    let central_dir_len = usize::try_from(central_dir.central_dir_size).map_err(|_| {
        PrintError::ProtocolError("3MF ZIP central directory length overflows usize".to_owned())
    })?;
    let mut central_dir_bytes = vec![0u8; central_dir_len];
    reader.seek(SeekFrom::Start(central_dir.central_dir_offset))?;
    reader.read_exact(&mut central_dir_bytes)?;

    let target_entry = format!("Metadata/plate_{plate_index}.gcode");
    let matched_local_offset = find_central_directory_entry(
        &central_dir_bytes,
        central_dir.entry_count,
        &target_entry,
        file_size,
    )?;

    let Some(local_offset) = matched_local_offset else {
        return Err(PrintError::ProtocolError(format!(
            "3MF archive is missing required sliced plate entry '{target_entry}'"
        )));
    };

    verify_local_entry_header(reader, local_offset, file_size, &target_entry)?;

    Ok(Validated3mfMeta {
        file_size,
        plate_entry: target_entry,
    })
}

fn locate_central_directory<R: Read + Seek>(
    reader: &mut R,
    file_size: u64,
) -> Result<CentralDirectoryLocator, PrintError> {
    let search_len = file_size.min(MAX_EOCD_SEARCH_BYTES);
    let search_start = file_size
        .checked_sub(search_len)
        .ok_or_else(|| PrintError::ProtocolError("ZIP EOCD search offset underflow".to_owned()))?;
    let search_len_usize = usize::try_from(search_len).map_err(|_| {
        PrintError::ProtocolError("ZIP EOCD search length overflows usize".to_owned())
    })?;

    let mut tail = vec![0u8; search_len_usize];
    reader.seek(SeekFrom::Start(search_start))?;
    reader.read_exact(&mut tail)?;

    let max_eocd_pos = tail.len().checked_sub(ZIP_EOCD_MIN_LEN).ok_or_else(|| {
        PrintError::ProtocolError("3MF archive truncated before ZIP EOCD".to_owned())
    })?;

    let mut eocd_pos = None;
    for pos in (0..=max_eocd_pos).rev() {
        let sig_end = pos
            .checked_add(4)
            .ok_or_else(|| PrintError::ProtocolError("ZIP EOCD scan overflow".to_owned()))?;
        if tail.get(pos..sig_end) == Some(ZIP_EOCD_SIG.as_slice()) {
            let comment_off = pos
                .checked_add(EOCD_OFF_COMMENT_LEN)
                .ok_or_else(|| PrintError::ProtocolError("ZIP EOCD comment overflow".to_owned()))?;
            let comment_len = usize::from(read_u16_le(&tail, comment_off)?);
            let expected_end = pos
                .checked_add(ZIP_EOCD_MIN_LEN)
                .and_then(|v| v.checked_add(comment_len));
            if expected_end == Some(tail.len()) {
                eocd_pos = Some(pos);
                break;
            }
        }
    }

    let Some(pos) = eocd_pos else {
        return Err(PrintError::ProtocolError(
            "3MF file is missing a valid ZIP end-of-central-directory record".to_owned(),
        ));
    };

    let disk_num = read_u16_le(&tail, checked_add(pos, EOCD_OFF_DISK_NUM)?)?;
    let cd_disk = read_u16_le(&tail, checked_add(pos, EOCD_OFF_CD_DISK)?)?;
    let total_entries = read_u16_le(&tail, checked_add(pos, EOCD_OFF_TOTAL_ENTRIES)?)?;
    let central_dir_size = read_u32_le(&tail, checked_add(pos, EOCD_OFF_CD_SIZE)?)?;
    let central_dir_offset = read_u32_le(&tail, checked_add(pos, EOCD_OFF_CD_OFFSET)?)?;

    if disk_num == ZIP64_SENTINEL_U16
        || cd_disk == ZIP64_SENTINEL_U16
        || total_entries == ZIP64_SENTINEL_U16
        || central_dir_size == ZIP64_SENTINEL_U32
        || central_dir_offset == ZIP64_SENTINEL_U32
    {
        return Err(PrintError::ProtocolError(
            "ZIP64 3MF archives (> 4 GiB or > 65534 entries) are not supported".to_owned(),
        ));
    }

    if disk_num != 0 || cd_disk != 0 {
        return Err(PrintError::ProtocolError(
            "multi-disk ZIP 3MF archives are not supported".to_owned(),
        ));
    }

    Ok(CentralDirectoryLocator {
        entry_count: u64::from(total_entries),
        central_dir_size: u64::from(central_dir_size),
        central_dir_offset: u64::from(central_dir_offset),
    })
}

fn find_central_directory_entry(
    central_dir_bytes: &[u8],
    entry_count: u64,
    target_entry: &str,
    file_size: u64,
) -> Result<Option<u64>, PrintError> {
    let mut offset = 0usize;
    let mut matched_offset = None;

    for _ in 0..entry_count {
        let header_end = checked_add(offset, ZIP_CD_HEADER_LEN)?;
        let header = central_dir_bytes.get(offset..header_end).ok_or_else(|| {
            PrintError::ProtocolError("ZIP central directory truncated inside header".to_owned())
        })?;
        if header[0..4] != ZIP_CENTRAL_DIR_SIG {
            return Err(PrintError::ProtocolError(
                "ZIP central directory entry signature mismatch".to_owned(),
            ));
        }

        let name_len = usize::from(read_u16_le(header, CD_OFF_NAME_LEN)?);
        let extra_len = usize::from(read_u16_le(header, CD_OFF_EXTRA_LEN)?);
        let comment_len = usize::from(read_u16_le(header, CD_OFF_COMMENT_LEN)?);
        let local_offset_32 = read_u32_le(header, CD_OFF_LOCAL_HEADER_OFFSET)?;
        if local_offset_32 == ZIP64_SENTINEL_U32 {
            return Err(PrintError::ProtocolError(
                "ZIP64 3MF entry offset (> 4 GiB) is not supported".to_owned(),
            ));
        }

        let name_start = header_end;
        let name_end = checked_add(name_start, name_len)?;
        let extra_end = checked_add(name_end, extra_len)?;
        let next_offset = checked_add(extra_end, comment_len)?;

        let name_bytes = central_dir_bytes.get(name_start..name_end).ok_or_else(|| {
            PrintError::ProtocolError("ZIP central directory truncated inside filename".to_owned())
        })?;
        if next_offset > central_dir_bytes.len() {
            return Err(PrintError::ProtocolError(
                "ZIP central directory truncated inside entry metadata".to_owned(),
            ));
        }

        let local_offset = u64::from(local_offset_32);
        let local_end = local_offset
            .checked_add(ZIP_LOCAL_HEADER_LEN as u64)
            .ok_or_else(|| {
                PrintError::ProtocolError("ZIP local file header offset overflow".to_owned())
            })?;
        if local_end > file_size {
            return Err(PrintError::ProtocolError(
                "ZIP entry local file header offset exceeds archive size".to_owned(),
            ));
        }

        if matched_offset.is_none() && name_bytes == target_entry.as_bytes() {
            matched_offset = Some(local_offset);
        }

        offset = next_offset;
    }

    Ok(matched_offset)
}

fn verify_local_entry_header<R: Read + Seek>(
    reader: &mut R,
    local_offset: u64,
    file_size: u64,
    expected_name: &str,
) -> Result<(), PrintError> {
    let mut local_hdr = [0u8; ZIP_LOCAL_HEADER_LEN];
    reader.seek(SeekFrom::Start(local_offset))?;
    reader.read_exact(&mut local_hdr)?;
    if local_hdr[0..4] != ZIP_LOCAL_HEADER_SIG {
        return Err(PrintError::ProtocolError(
            "3MF matched plate entry does not point to a valid ZIP local file header".to_owned(),
        ));
    }

    let name_len = usize::from(read_u16_le(&local_hdr, LOCAL_OFF_NAME_LEN)?);
    let name_end = local_offset
        .checked_add(ZIP_LOCAL_HEADER_LEN as u64)
        .and_then(|v| v.checked_add(name_len as u64))
        .ok_or_else(|| PrintError::ProtocolError("ZIP local entry name overflow".to_owned()))?;
    if name_end > file_size {
        return Err(PrintError::ProtocolError(
            "ZIP local entry filename extends past end of file".to_owned(),
        ));
    }

    if name_len != expected_name.len() {
        return Err(PrintError::ProtocolError(
            "ZIP local entry filename disagrees with central directory".to_owned(),
        ));
    }

    let mut local_name = vec![0u8; name_len];
    reader.read_exact(&mut local_name)?;
    if local_name != expected_name.as_bytes() {
        return Err(PrintError::ProtocolError(
            "ZIP local entry filename disagrees with central directory".to_owned(),
        ));
    }

    Ok(())
}

fn checked_add(lhs: usize, rhs: usize) -> Result<usize, PrintError> {
    lhs.checked_add(rhs)
        .ok_or_else(|| PrintError::ProtocolError("ZIP offset arithmetic overflow".to_owned()))
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, PrintError> {
    let end = checked_add(offset, 2)?;
    let slice = buf
        .get(offset..end)
        .ok_or_else(|| PrintError::ProtocolError("ZIP record truncated reading u16".to_owned()))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, PrintError> {
    let end = checked_add(offset, 4)?;
    let slice = buf
        .get(offset..end)
        .ok_or_else(|| PrintError::ProtocolError("ZIP record truncated reading u32".to_owned()))?;
    Ok(u32::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3],
    ]))
}
