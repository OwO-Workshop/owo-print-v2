// SPDX-License-Identifier: Apache-2.0

//! Bambu Lab LAN-only Implicit FTPS (`:990`) `.gcode.3mf` validation and upload client.

pub mod client;
pub mod validate;

pub use client::{BambuFtpsConfig, BambuFtpsUploader, parse_pasv_response};
pub use validate::{
    MAX_REMOTE_SEGMENT_LEN, ResolvedUploadTarget, Validated3mfMeta, resolve_upload_paths,
    sanitize_remote_dir, sanitize_remote_filename, validate_3mf_bytes, validate_3mf_file,
};

pub const BAMBU_FTPS_PORT: u16 = 990;
pub const BAMBU_FTPS_USERNAME: &str = "bblp";
pub const DEFAULT_PLATE_INDEX: u32 = 1;
pub const FTPS_UPLOAD_CHUNK_BYTES: usize = 64 * 1024;
pub const FTPS_IO_TIMEOUT_SECS: u64 = 30;
pub const FTPS_MAX_LIST_BYTES: usize = 256 * 1024;
pub const FTPS_MAX_LIST_ENTRIES: usize = 1024;
