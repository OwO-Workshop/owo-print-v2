// SPDX-License-Identifier: Apache-2.0

//! Hardened pure-Rust `.3mf` ZIP/XML/JSON/G-code/PNG metadata and thumbnail inspector.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{Read, Seek};
use std::path::{Component, Path};

use md5::{Digest, Md5};
use quick_xml::Reader as XmlReader;
use quick_xml::events::{BytesStart, Event};
use serde::{Deserialize, Serialize};
use serde_json::Value as JsonValue;
use zip::ZipArchive;

use crate::core::error::PrintError;
use crate::core::safety::TempCaps;
use crate::slicer::discovery::has_control_or_nul;
use crate::slicer::error::InspectError;

pub const MAX_ARCHIVE_FILE_BYTES: u64 = 512 * 1024 * 1024;
pub const MAX_ZIP_ENTRY_COUNT: usize = 2048;
pub const MAX_CONFIG_ENTRY_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_PNG_ENTRY_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_GCODE_HEADER_BYTES: u64 = 64 * 1024;
pub const MAX_MD5_ENTRY_BYTES: u64 = 256;
pub const MAX_CUMULATIVE_INSPECT_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_COMPRESSION_RATIO: u64 = 100;
pub const MIN_RATIO_CHECK_BYTES: u64 = 4096;
pub const MAX_XML_DEPTH: usize = 64;
pub const MAX_PNG_DIMENSION: u32 = 16_384;
pub const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
pub const SENTINEL_UNUSED_FILAMENT_ID: u32 = 255;
pub const MAX_FORBIDDEN_GCODE_HITS: usize = 64;

/// Dangerous `(letter, major)` G-code commands that should never appear in a sliced `.gcode.3mf`
/// plate (laser/spindle activation, raw pin writes, PID/thermal tuning, factory reset, firmware
/// update, thermal-runaway halt clearing, and probe/home offset overrides).
///
/// Stock Bambu Lab H2C start/end motion and status commands (`M201`, `M203`, `M211`, `M500`,
/// `M1002`) are intentionally excluded so genuine H2C sliced plates pass cleanly.
pub const SLICE_GCODE_FORBIDDEN_COMMANDS: &[(char, u32)] = &[
    ('M', 3),
    ('M', 4),
    ('M', 42),
    ('M', 92),
    ('M', 121),
    ('M', 206),
    ('M', 290),
    ('M', 301),
    ('M', 302),
    ('M', 303),
    ('M', 304),
    ('M', 306),
    ('M', 428),
    ('M', 502),
    ('M', 851),
    ('M', 906),
    ('M', 997),
    ('M', 999),
];

const UNIX_FILE_TYPE_MASK: u32 = 0o170_000;
const UNIX_SYMLINK_MODE: u32 = 0o120_000;
const GCODE_STREAM_CHUNK_BYTES: usize = 32 * 1024;
const MAX_GCODE_SCAN_LINE_BYTES: usize = 4 * 1024;
const MIN_PNG_IHDR_TOTAL_BYTES: usize = 33;
const PNG_IHDR_PAYLOAD_LEN: u32 = 13;
const MD5_HEX_LEN: usize = 32;
const SECS_PER_DAY: u64 = 86_400;
const SECS_PER_HOUR: u64 = 3_600;
const SECS_PER_MINUTE: u64 = 60;
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectLimits {
    pub max_archive_file_bytes: u64,
    pub max_zip_entry_count: usize,
    pub max_config_entry_bytes: u64,
    pub max_png_entry_bytes: u64,
    pub max_gcode_header_bytes: u64,
    pub max_cumulative_bytes: u64,
    pub max_compression_ratio: u64,
}

impl Default for InspectLimits {
    fn default() -> Self {
        Self {
            max_archive_file_bytes: MAX_ARCHIVE_FILE_BYTES,
            max_zip_entry_count: MAX_ZIP_ENTRY_COUNT,
            max_config_entry_bytes: MAX_CONFIG_ENTRY_BYTES,
            max_png_entry_bytes: MAX_PNG_ENTRY_BYTES,
            max_gcode_header_bytes: MAX_GCODE_HEADER_BYTES,
            max_cumulative_bytes: MAX_CUMULATIVE_INSPECT_BYTES,
            max_compression_ratio: MAX_COMPRESSION_RATIO,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InspectOptions {
    pub limits: InspectLimits,
    pub verify_md5: bool,
    pub extract_thumbnails: bool,
    pub require_sliced: bool,
}

impl Default for InspectOptions {
    fn default() -> Self {
        Self {
            limits: InspectLimits::default(),
            verify_md5: true,
            extract_thumbnails: true,
            require_sliced: false,
        }
    }
}

/// A forbidden G-code command detected during plate G-code safety inspection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForbiddenGcodeHit {
    pub line_number: usize,
    pub command: String,
    pub letter: char,
    pub major: u32,
}

/// Pre-upload safety report extracted by streaming a sliced plate's G-code.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PlateGcodeSafetyReport {
    pub plate_index: u32,
    pub lines_scanned: usize,
    pub peak_nozzle_temp_c: Option<f64>,
    pub peak_bed_temp_c: Option<f64>,
    pub peak_chamber_temp_c: Option<f64>,
    pub forbidden_commands: Vec<ForbiddenGcodeHit>,
}

impl PlateGcodeSafetyReport {
    /// Verifies that peak G-code temperatures are within `caps` and no forbidden commands appear.
    pub fn validate_against(&self, caps: &TempCaps) -> Result<(), PrintError> {
        if let Some(hit) = self.forbidden_commands.first() {
            return Err(PrintError::SafetyRejected(format!(
                "plate {} G-code contains forbidden command {} at line {} ({} total hit(s))",
                self.plate_index,
                hit.command,
                hit.line_number,
                self.forbidden_commands.len()
            )));
        }
        check_peak_temp(
            self.plate_index,
            "nozzle",
            self.peak_nozzle_temp_c,
            caps.nozzle_c,
        )?;
        check_peak_temp(self.plate_index, "bed", self.peak_bed_temp_c, caps.bed_c)?;
        check_peak_temp(
            self.plate_index,
            "chamber",
            self.peak_chamber_temp_c,
            caps.chamber_c,
        )?;
        Ok(())
    }
}

fn check_peak_temp(
    plate_index: u32,
    heater: &str,
    peak: Option<f64>,
    cap_c: u16,
) -> Result<(), PrintError> {
    if let Some(temp) = peak
        && (!temp.is_finite() || temp < 0.0 || temp > f64::from(cap_c))
    {
        return Err(PrintError::SafetyRejected(format!(
            "plate {plate_index} peak {heater} temperature {temp} C exceeds 0..={cap_c} C limit"
        )));
    }
    Ok(())
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SlicedArchiveManifest {
    pub client_type: Option<String>,
    pub client_version: Option<String>,
    pub plates: Vec<SlicedPlateManifest>,
    pub project_settings: Option<ProjectSettingsSummary>,
    pub model_extruder_bindings: Vec<ModelExtruderBinding>,
    pub total_prediction_secs: u64,
    pub total_weight_grams: f64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SlicedPlateManifest {
    pub index: u32,
    pub printer_model_id: Option<String>,
    pub nozzle_diameters: Vec<f64>,
    pub prediction_secs: Option<u64>,
    pub weight_grams: Option<f64>,
    pub support_used: Option<bool>,
    pub outside: Option<bool>,
    pub layer_count: Option<u32>,
    pub gcode_md5: Option<String>,
    pub gcode_md5_verified: bool,
    pub gcode_nozzle_temp_c: Option<f64>,
    pub gcode_bed_temp_c: Option<f64>,
    pub objects: Vec<PlateObject>,
    pub filaments: Vec<FilamentUsage>,
    pub thumbnail: Option<PlateThumbnail>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct FilamentUsage {
    pub id: u32,
    pub tray_info_idx: Option<String>,
    pub filament_type: Option<String>,
    pub color: Option<String>,
    pub used_m: Option<f64>,
    pub used_g: Option<f64>,
    pub group_id: Option<String>,
    pub nozzle_diameter: Option<f64>,
    pub volume_type: Option<String>,
    pub used_for_object: Option<bool>,
    pub used_for_support: Option<bool>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlateObject {
    pub identify_id: String,
    pub name: String,
    pub skipped: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelExtruderBinding {
    pub object_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_name: Option<String>,
    pub part_id: Option<String>,
    pub plate_index: Option<u32>,
    pub extruder: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProjectSettingsSummary {
    pub printer_model: Option<String>,
    pub curr_bed_type: Option<String>,
    pub printable_height_mm: Option<f64>,
    pub nozzle_diameters: Vec<f64>,
    pub nozzle_temperatures_c: Vec<f64>,
    pub nozzle_temperatures_initial_layer_c: Vec<f64>,
    pub hot_plate_temps_c: Vec<f64>,
    pub textured_plate_temps_c: Vec<f64>,
    pub cool_plate_temps_c: Vec<f64>,
    pub eng_plate_temps_c: Vec<f64>,
    pub filament_types: Vec<String>,
    pub filament_colours: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlateThumbnail {
    pub entry_name: String,
    pub width: u32,
    pub height: u32,
    pub png_bytes: Vec<u8>,
}

pub fn inspect_3mf(path: &Path) -> Result<SlicedArchiveManifest, InspectError> {
    inspect_3mf_with_options(path, &InspectOptions::default())
}

pub fn inspect_3mf_with_options(
    path: &Path,
    options: &InspectOptions,
) -> Result<SlicedArchiveManifest, InspectError> {
    let (file, archive_size) = open_validated_archive(path, &options.limits)?;
    inspect_3mf_reader(file, archive_size, options)
}

fn open_validated_archive(path: &Path, limits: &InspectLimits) -> Result<(File, u64), InspectError> {
    if path.as_os_str().is_empty()
        || has_control_or_nul(path.as_os_str())
        || path.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(InspectError::ZipTraversal {
            entry: path.display().to_string(),
        });
    }

    let sym_meta = fs::symlink_metadata(path)?;
    if sym_meta.file_type().is_symlink() {
        return Err(InspectError::ZipSymlink {
            entry: path.display().to_string(),
        });
    }
    if !sym_meta.is_file() {
        return Err(InspectError::MalformedMetadata {
            entry: path.display().to_string(),
            detail: "archive path is not a regular file".to_owned(),
        });
    }
    if sym_meta.len() > limits.max_archive_file_bytes {
        return Err(InspectError::ArchiveTooLarge {
            actual_bytes: sym_meta.len(),
            max_bytes: limits.max_archive_file_bytes,
        });
    }

    let file = File::open(path)?;
    let file_meta = file.metadata()?;
    if !file_meta.is_file() {
        return Err(InspectError::MalformedMetadata {
            entry: path.display().to_string(),
            detail: "opened archive is not a regular file".to_owned(),
        });
    }

    Ok((file, file_meta.len()))
}

fn index_validated_zip_entries<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    archive_size_bytes: u64,
    limits: &InspectLimits,
) -> Result<HashMap<String, usize>, InspectError> {
    if archive.len() > limits.max_zip_entry_count {
        return Err(InspectError::TooManyEntries {
            count: archive.len(),
            max_entries: limits.max_zip_entry_count,
        });
    }

    let mut entry_indices: HashMap<String, usize> = HashMap::with_capacity(archive.len());
    let mut seen_case_folded: HashSet<String> = HashSet::with_capacity(archive.len());
    for i in 0..archive.len() {
        let entry = archive.by_index_raw(i)?;
        let name = entry.name()?.into_owned();
        validate_zip_entry_name(&name)?;

        let folded = name.to_ascii_lowercase();
        if !seen_case_folded.insert(folded) {
            return Err(InspectError::MalformedMetadata {
                entry: name,
                detail: "duplicate ZIP entry name rejected fail-closed".to_owned(),
            });
        }

        let is_unix_symlink = entry
            .unix_mode()
            .is_some_and(|mode| (mode & UNIX_FILE_TYPE_MASK) == UNIX_SYMLINK_MODE);
        if entry.is_symlink() || is_unix_symlink {
            return Err(InspectError::ZipSymlink { entry: name });
        }

        if entry.compressed_size() > archive_size_bytes {
            return Err(InspectError::ZipBombExceeded {
                entry: name,
                detail: format!(
                    "declared compressed size {} exceeds archive size {archive_size_bytes}",
                    entry.compressed_size()
                ),
            });
        }

        check_compression_ratio(
            &name,
            entry.size(),
            entry.compressed_size(),
            limits.max_compression_ratio,
        )?;

        entry_indices.insert(name, i);
    }
    Ok(entry_indices)
}

pub fn inspect_3mf_reader<R: Read + Seek>(
    reader: R,
    archive_size_bytes: u64,
    options: &InspectOptions,
) -> Result<SlicedArchiveManifest, InspectError> {
    let limits = &options.limits;
    if archive_size_bytes > limits.max_archive_file_bytes {
        return Err(InspectError::ArchiveTooLarge {
            actual_bytes: archive_size_bytes,
            max_bytes: limits.max_archive_file_bytes,
        });
    }

    let mut archive = ZipArchive::new(reader)?;
    let entry_indices = index_validated_zip_entries(&mut archive, archive_size_bytes, limits)?;

    let mut manifest = SlicedArchiveManifest::default();
    let mut cumulative_bytes: u64 = 0;
    let mut cumulative_streamed_bytes: u64 = 0;

    if let Some(&idx) = entry_indices.get("Metadata/slice_info.config") {
        let bytes = read_bounded_entry(
            &mut archive,
            idx,
            "Metadata/slice_info.config",
            limits.max_config_entry_bytes,
            limits,
            &mut cumulative_bytes,
        )?;
        parse_slice_info_xml("Metadata/slice_info.config", &bytes, &mut manifest)?;
    }

    if let Some(&idx) = entry_indices.get("Metadata/project_settings.config") {
        let bytes = read_bounded_entry(
            &mut archive,
            idx,
            "Metadata/project_settings.config",
            limits.max_config_entry_bytes,
            limits,
            &mut cumulative_bytes,
        )?;
        manifest.project_settings = Some(parse_project_settings_json(
            "Metadata/project_settings.config",
            &bytes,
        )?);
    }

    if let Some(&idx) = entry_indices.get("Metadata/model_settings.config") {
        let bytes = read_bounded_entry(
            &mut archive,
            idx,
            "Metadata/model_settings.config",
            limits.max_config_entry_bytes,
            limits,
            &mut cumulative_bytes,
        )?;
        manifest.model_extruder_bindings =
            parse_model_settings_xml("Metadata/model_settings.config", &bytes)?;
    }

    for plate in &mut manifest.plates {
        let md5_entry_name = format!("Metadata/plate_{}.gcode.md5", plate.index);
        if let Some(&md5_idx) = entry_indices.get(&md5_entry_name) {
            let md5_bytes = read_bounded_entry(
                &mut archive,
                md5_idx,
                &md5_entry_name,
                MAX_MD5_ENTRY_BYTES,
                limits,
                &mut cumulative_bytes,
            )?;
            let expected_md5 = parse_md5_file(&md5_entry_name, &md5_bytes)?;
            plate.gcode_md5 = Some(expected_md5);
        }

        let gcode_entry_name = format!("Metadata/plate_{}.gcode", plate.index);
        if let Some(&gcode_idx) = entry_indices.get(&gcode_entry_name) {
            let expected_md5 = if options.verify_md5 {
                plate.gcode_md5.as_deref()
            } else {
                None
            };
            let header_info = inspect_gcode_entry(
                &mut archive,
                gcode_idx,
                &gcode_entry_name,
                limits,
                expected_md5,
                &mut cumulative_bytes,
                &mut cumulative_streamed_bytes,
            )?;
            if options.require_sliced && header_info.bytes_seen == 0 {
                return Err(InspectError::MalformedMetadata {
                    entry: gcode_entry_name,
                    detail: "plate G-code entry is empty".to_owned(),
                });
            }
            plate.layer_count = header_info.layer_count;
            plate.gcode_nozzle_temp_c = header_info.nozzle_temp_c;
            plate.gcode_bed_temp_c = header_info.bed_temp_c;
            if plate.prediction_secs.is_none() {
                plate.prediction_secs = header_info.estimated_secs;
            }
            if expected_md5.is_some() {
                plate.gcode_md5_verified = true;
            }
        } else if options.require_sliced {
            return Err(InspectError::MalformedMetadata {
                entry: gcode_entry_name,
                detail: "sliced plate is missing Metadata/plate_<N>.gcode".to_owned(),
            });
        } else if options.verify_md5 && plate.gcode_md5.is_some() {
            return Err(InspectError::MalformedMetadata {
                entry: gcode_entry_name,
                detail: "MD5 digest present without matching plate G-code entry".to_owned(),
            });
        }

        if options.extract_thumbnails {
            let primary_png = format!("Metadata/plate_{}.png", plate.index);
            let fallback_png = format!("Metadata/plate_{}_small.png", plate.index);
            let chosen = entry_indices
                .get(&primary_png)
                .map(|&idx| (primary_png.as_str(), idx))
                .or_else(|| {
                    entry_indices
                        .get(&fallback_png)
                        .map(|&idx| (fallback_png.as_str(), idx))
                });

            if let Some((png_name, png_idx)) = chosen {
                let png_bytes = read_bounded_entry(
                    &mut archive,
                    png_idx,
                    png_name,
                    limits.max_png_entry_bytes,
                    limits,
                    &mut cumulative_bytes,
                )?;
                let (width, height) = validate_png_header(png_name, &png_bytes)?;
                plate.thumbnail = Some(PlateThumbnail {
                    entry_name: png_name.to_owned(),
                    width,
                    height,
                    png_bytes,
                });
            }
        }
    }

    if options.require_sliced && manifest.plates.is_empty() {
        return Err(InspectError::MalformedMetadata {
            entry: "Metadata/slice_info.config".to_owned(),
            detail: "archive contains no sliced plates (unsliced .3mf rejected)".to_owned(),
        });
    }

    manifest.total_prediction_secs = manifest.plates.iter().fold(0u64, |acc, p| {
        acc.saturating_add(p.prediction_secs.unwrap_or(0))
    });
    manifest.total_weight_grams = manifest.plates.iter().filter_map(|p| p.weight_grams).sum();

    Ok(manifest)
}

/// Streams `Metadata/plate_<plate_index>.gcode` from a `.gcode.3mf` file and extracts peak heater
/// temperatures (`M104`/`M109`, `M140`/`M190`, `M141`/`M191`) plus any forbidden commands.
pub fn inspect_plate_gcode_safety(
    path: &Path,
    plate_index: u32,
    forbidden: &[(char, u32)],
) -> Result<PlateGcodeSafetyReport, InspectError> {
    let limits = InspectLimits::default();
    let (file, archive_size) = open_validated_archive(path, &limits)?;
    inspect_plate_gcode_safety_reader(file, archive_size, plate_index, forbidden, &limits)
}

/// Streaming reader variant of [`inspect_plate_gcode_safety`] with bounded memory and ZIP-bomb
/// ratio checks.
pub fn inspect_plate_gcode_safety_reader<R: Read + Seek>(
    reader: R,
    archive_size_bytes: u64,
    plate_index: u32,
    forbidden: &[(char, u32)],
    limits: &InspectLimits,
) -> Result<PlateGcodeSafetyReport, InspectError> {
    if plate_index == 0 {
        return Err(InspectError::MalformedMetadata {
            entry: "Metadata/plate_0.gcode".to_owned(),
            detail: "plate_index must be >= 1".to_owned(),
        });
    }
    if archive_size_bytes > limits.max_archive_file_bytes {
        return Err(InspectError::ArchiveTooLarge {
            actual_bytes: archive_size_bytes,
            max_bytes: limits.max_archive_file_bytes,
        });
    }

    let mut archive = ZipArchive::new(reader)?;
    let entry_indices = index_validated_zip_entries(&mut archive, archive_size_bytes, limits)?;
    let target_name = format!("Metadata/plate_{plate_index}.gcode");
    let gcode_idx = entry_indices
        .get(&target_name)
        .copied()
        .ok_or_else(|| InspectError::MalformedMetadata {
            entry: target_name.clone(),
            detail: "plate G-code entry not found in archive".to_owned(),
        })?;

    let mut entry = archive.by_index(gcode_idx)?;
    let compressed_size = entry.compressed_size();
    let mut report = PlateGcodeSafetyReport {
        plate_index,
        ..PlateGcodeSafetyReport::default()
    };
    let mut chunk = [0u8; GCODE_STREAM_CHUNK_BYTES];
    let mut line_buf: Vec<u8> = Vec::with_capacity(256);
    let mut streamed: u64 = 0;
    let mut in_semi_comment = false;
    let mut prev_was_cr = false;

    loop {
        let read_n = entry.read(&mut chunk)?;
        if read_n == 0 {
            break;
        }
        streamed = streamed
            .checked_add(read_n as u64)
            .ok_or_else(|| InspectError::ZipBombExceeded {
                entry: target_name.clone(),
                detail: "G-code safety stream byte counter overflow".to_owned(),
            })?;
        if streamed > limits.max_archive_file_bytes {
            return Err(InspectError::ZipBombExceeded {
                entry: target_name.clone(),
                detail: format!(
                    "G-code stream exceeded maximum allowed size of {} bytes",
                    limits.max_archive_file_bytes
                ),
            });
        }
        check_compression_ratio(
            &target_name,
            streamed,
            compressed_size,
            limits.max_compression_ratio,
        )?;

        for &byte in &chunk[..read_n] {
            if byte == b'\r' {
                scan_gcode_line_bytes(&line_buf, forbidden, &mut report);
                line_buf.clear();
                in_semi_comment = false;
                prev_was_cr = true;
            } else if byte == b'\n' {
                if prev_was_cr && line_buf.is_empty() && !in_semi_comment {
                    prev_was_cr = false;
                    continue;
                }
                scan_gcode_line_bytes(&line_buf, forbidden, &mut report);
                line_buf.clear();
                in_semi_comment = false;
                prev_was_cr = false;
            } else {
                prev_was_cr = false;
                if in_semi_comment {
                    continue;
                }
                if byte == b';' {
                    in_semi_comment = true;
                    continue;
                }
                if line_buf.len() >= MAX_GCODE_SCAN_LINE_BYTES {
                    return Err(InspectError::MalformedMetadata {
                        entry: target_name,
                        detail: format!(
                            "non-comment G-code line {} exceeds maximum length of {MAX_GCODE_SCAN_LINE_BYTES} bytes",
                            report.lines_scanned.saturating_add(1)
                        ),
                    });
                }
                line_buf.push(byte);
            }
        }
    }
    if !line_buf.is_empty() || in_semi_comment {
        scan_gcode_line_bytes(&line_buf, forbidden, &mut report);
    }
    if streamed == 0 {
        return Err(InspectError::MalformedMetadata {
            entry: target_name,
            detail: "plate G-code entry is empty".to_owned(),
        });
    }

    Ok(report)
}

/// Scans an in-memory G-code payload for peak heater temperatures and forbidden commands.
#[must_use]
pub fn scan_gcode_safety(
    plate_index: u32,
    gcode: &str,
    forbidden: &[(char, u32)],
) -> PlateGcodeSafetyReport {
    let mut report = PlateGcodeSafetyReport {
        plate_index,
        ..PlateGcodeSafetyReport::default()
    };
    let bytes = gcode.as_bytes();
    let mut start = 0;
    let mut idx = 0;
    while idx < bytes.len() {
        if bytes[idx] == b'\r' || bytes[idx] == b'\n' {
            scan_gcode_line_str(&gcode[start..idx], forbidden, &mut report);
            if bytes[idx] == b'\r' && idx + 1 < bytes.len() && bytes[idx + 1] == b'\n' {
                idx += 2;
            } else {
                idx += 1;
            }
            start = idx;
        } else {
            idx += 1;
        }
    }
    if start < bytes.len() {
        scan_gcode_line_str(&gcode[start..], forbidden, &mut report);
    }
    report
}

fn scan_gcode_line_bytes(
    line_bytes: &[u8],
    forbidden: &[(char, u32)],
    report: &mut PlateGcodeSafetyReport,
) {
    let line = String::from_utf8_lossy(line_bytes);
    scan_gcode_line_str(&line, forbidden, report);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaterKind {
    Nozzle,
    Bed,
    Chamber,
}

fn record_heater_temp(slot: &mut Option<f64>, temp: f64) {
    *slot = Some(match *slot {
        None => temp,
        // Never allow a later safe reading to mask a prior negative or non-finite target.
        Some(cur) if !cur.is_finite() || cur < 0.0 => cur,
        Some(_) if !temp.is_finite() || temp < 0.0 => temp,
        Some(cur) => cur.max(temp),
    });
}

fn scan_gcode_line_str(
    raw_line: &str,
    forbidden: &[(char, u32)],
    report: &mut PlateGcodeSafetyReport,
) {
    report.lines_scanned = report.lines_scanned.saturating_add(1);
    let no_semi = raw_line.split(';').next().unwrap_or("");
    let no_checksum = no_semi.split('*').next().unwrap_or("");
    let cleaned = strip_paren_comments(no_checksum);

    let mut active_heater: Option<HeaterKind> = None;
    for raw_tok in cleaned.split_ascii_whitespace() {
        let mut rest = raw_tok;
        while !rest.is_empty() {
            let bytes = rest.as_bytes();
            let letter = bytes[0].to_ascii_uppercase() as char;
            if !letter.is_ascii_alphabetic() {
                break;
            }
            let after_letter = &rest[1..];

            // Scan contiguous numeric value `[+-]?[0-9.]*` right after the word letter.
            let num_end = scan_gcode_number_prefix(after_letter);
            let value_str = &after_letter[..num_end];

            if value_str.is_empty() {
                // Reject malformed/non-finite heater parameter targets (e.g., `M104 Sinf`, `M104 S`)
                // fail-closed by recording `+inf`, while ignoring non-numeric text tokens on other commands.
                if let Some(heater) = active_heater
                    && matches!(letter, 'S' | 'R')
                {
                    let slot = match heater {
                        HeaterKind::Nozzle => &mut report.peak_nozzle_temp_c,
                        HeaterKind::Bed => &mut report.peak_bed_temp_c,
                        HeaterKind::Chamber => &mut report.peak_chamber_temp_c,
                    };
                    record_heater_temp(slot, f64::INFINITY);
                }
                break;
            }

            let word = &rest[..1 + num_end];
            if let Some((cmd_letter, major)) = parse_gcode_command_head(word) {
                if forbidden.contains(&(cmd_letter, major))
                    && report.forbidden_commands.len() < MAX_FORBIDDEN_GCODE_HITS
                {
                    report.forbidden_commands.push(ForbiddenGcodeHit {
                        line_number: report.lines_scanned,
                        command: word.to_ascii_uppercase(),
                        letter: cmd_letter,
                        major,
                    });
                }
                // `T<n>` following `M104`/`M109` selects the target extruder and must not clear
                // `active_heater` before the subsequent `S<temp>` / `R<temp>` parameter.
                if !(cmd_letter == 'T' && active_heater == Some(HeaterKind::Nozzle)) {
                    active_heater = match (cmd_letter, major) {
                        ('M', 104 | 109) => Some(HeaterKind::Nozzle),
                        ('M', 140 | 190) => Some(HeaterKind::Bed),
                        ('M', 141 | 191) => Some(HeaterKind::Chamber),
                        _ => None,
                    };
                }
            } else if let Some(heater) = active_heater
                && matches!(letter, 'S' | 'R')
            {
                let parsed = value_str
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite())
                    .unwrap_or(f64::INFINITY);
                let slot = match heater {
                    HeaterKind::Nozzle => &mut report.peak_nozzle_temp_c,
                    HeaterKind::Bed => &mut report.peak_bed_temp_c,
                    HeaterKind::Chamber => &mut report.peak_chamber_temp_c,
                };
                record_heater_temp(slot, parsed);
            }

            rest = &after_letter[num_end..];
        }
    }
}

fn scan_gcode_number_prefix(s: &str) -> usize {
    let bytes = s.as_bytes();
    let mut i = 0;
    if i < bytes.len() && matches!(bytes[i], b'+' | b'-') {
        i += 1;
    }
    let mut has_digit = false;
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') {
        if bytes[i].is_ascii_digit() {
            has_digit = true;
        }
        i += 1;
    }
    if has_digit { i } else { 0 }
}

fn strip_paren_comments(input: &str) -> String {
    if !input.contains('(') {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut depth: u32 = 0;
    for ch in input.chars() {
        match ch {
            '(' => {
                if depth == 0 {
                    out.push(' ');
                }
                depth = depth.saturating_add(1);
            }
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(ch),
            _ => {}
        }
    }
    out
}

fn parse_gcode_command_head(token: &str) -> Option<(char, u32)> {
    let mut chars = token.chars();
    let letter = chars.next()?.to_ascii_uppercase();
    if !matches!(letter, 'G' | 'M' | 'T') {
        return None;
    }
    let rest = chars.as_str();
    let major_str = rest.split_once('.').map_or(rest, |(m, _)| m);
    if major_str.is_empty() || !major_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let major = major_str.parse::<u32>().ok()?;
    Some((letter, major))
}

fn validate_zip_entry_name(name: &str) -> Result<(), InspectError> {
    if name.is_empty()
        || name.starts_with('/')
        || name.starts_with('\\')
        || name.contains('\\')
        || has_control_or_nul(OsStr::new(name))
    {
        return Err(InspectError::ZipTraversal {
            entry: name.to_owned(),
        });
    }

    let trimmed = name.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(InspectError::ZipTraversal {
            entry: name.to_owned(),
        });
    }

    for (idx, seg) in trimmed.split('/').enumerate() {
        if seg.is_empty() || seg == "." || seg == ".." || (idx == 0 && seg.contains(':')) {
            return Err(InspectError::ZipTraversal {
                entry: name.to_owned(),
            });
        }
    }

    Ok(())
}

fn check_compression_ratio(
    entry_name: &str,
    uncompressed_bytes: u64,
    compressed_bytes: u64,
    max_ratio: u64,
) -> Result<(), InspectError> {
    if uncompressed_bytes < MIN_RATIO_CHECK_BYTES {
        return Ok(());
    }
    let denom = u128::from(compressed_bytes.max(1));
    let max_allowed = denom.saturating_mul(u128::from(max_ratio));
    if u128::from(uncompressed_bytes) > max_allowed {
        return Err(InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: format!(
                "decompressed size {uncompressed_bytes} exceeds {max_ratio}:1 ratio for {compressed_bytes} compressed bytes"
            ),
        });
    }
    Ok(())
}

fn read_bounded_entry<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    entry_name: &str,
    entry_limit: u64,
    limits: &InspectLimits,
    cumulative_bytes: &mut u64,
) -> Result<Vec<u8>, InspectError> {
    let entry = archive.by_index(index)?;
    let compressed_size = entry.compressed_size();

    let remaining_budget = limits
        .max_cumulative_bytes
        .checked_sub(*cumulative_bytes)
        .ok_or_else(|| InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: "cumulative inspector byte budget exhausted".to_owned(),
        })?;
    let effective_limit = entry_limit.min(remaining_budget);

    let take_limit =
        effective_limit
            .checked_add(1)
            .ok_or_else(|| InspectError::ZipBombExceeded {
                entry: entry_name.to_owned(),
                detail: "byte read limit overflow".to_owned(),
            })?;
    let mut buf = Vec::new();
    entry.take(take_limit).read_to_end(&mut buf)?;

    let actual_len = buf.len() as u64;
    if actual_len > entry_limit {
        return Err(InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: format!("entry exceeds maximum allowed size of {entry_limit} bytes"),
        });
    }
    if actual_len > remaining_budget {
        return Err(InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: format!(
                "cumulative inspector byte budget of {} bytes exceeded",
                limits.max_cumulative_bytes
            ),
        });
    }

    check_compression_ratio(
        entry_name,
        actual_len,
        compressed_size,
        limits.max_compression_ratio,
    )?;

    *cumulative_bytes =
        cumulative_bytes
            .checked_add(actual_len)
            .ok_or_else(|| InspectError::ZipBombExceeded {
                entry: entry_name.to_owned(),
                detail: "cumulative byte counter overflow".to_owned(),
            })?;

    Ok(buf)
}

#[derive(Debug, Default)]
struct GcodeHeaderInfo {
    bytes_seen: u64,
    layer_count: Option<u32>,
    nozzle_temp_c: Option<f64>,
    bed_temp_c: Option<f64>,
    estimated_secs: Option<u64>,
}

fn inspect_gcode_entry<R: Read + Seek>(
    archive: &mut ZipArchive<R>,
    index: usize,
    entry_name: &str,
    limits: &InspectLimits,
    expected_md5: Option<&str>,
    cumulative_bytes: &mut u64,
    cumulative_streamed_bytes: &mut u64,
) -> Result<GcodeHeaderInfo, InspectError> {
    let remaining_budget = limits
        .max_cumulative_bytes
        .checked_sub(*cumulative_bytes)
        .ok_or_else(|| InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: "cumulative inspector byte budget exhausted".to_owned(),
        })?;

    let mut entry = archive.by_index(index)?;
    let compressed_size = entry.compressed_size();
    let header_cap =
        usize::try_from(limits.max_gcode_header_bytes.min(remaining_budget)).unwrap_or(usize::MAX);

    let mut header_bytes = Vec::with_capacity(header_cap.min(GCODE_STREAM_CHUNK_BYTES));
    let mut header_truncated = false;
    let bytes_seen: u64;

    if let Some(expected) = expected_md5 {
        let mut hasher = Md5::new();
        let mut chunk = [0u8; GCODE_STREAM_CHUNK_BYTES];
        let mut entry_streamed: u64 = 0;

        loop {
            let read_n = entry.read(&mut chunk)?;
            if read_n == 0 {
                break;
            }
            let slice = &chunk[..read_n];
            entry_streamed = entry_streamed.checked_add(read_n as u64).ok_or_else(|| {
                InspectError::ZipBombExceeded {
                    entry: entry_name.to_owned(),
                    detail: "G-code stream byte counter overflow".to_owned(),
                }
            })?;
            *cumulative_streamed_bytes = cumulative_streamed_bytes
                .checked_add(read_n as u64)
                .ok_or_else(|| InspectError::ZipBombExceeded {
                    entry: entry_name.to_owned(),
                    detail: "cumulative G-code stream byte counter overflow".to_owned(),
                })?;
            if *cumulative_streamed_bytes > limits.max_archive_file_bytes {
                return Err(InspectError::ZipBombExceeded {
                    entry: entry_name.to_owned(),
                    detail: format!(
                        "cumulative G-code stream exceeded maximum allowed size of {} bytes",
                        limits.max_archive_file_bytes
                    ),
                });
            }
            check_compression_ratio(
                entry_name,
                entry_streamed,
                compressed_size,
                limits.max_compression_ratio,
            )?;

            hasher.update(slice);
            if header_bytes.len() < header_cap {
                let remaining = header_cap.saturating_sub(header_bytes.len());
                let take_n = remaining.min(slice.len());
                header_bytes.extend_from_slice(&slice[..take_n]);
                if take_n < slice.len() {
                    header_truncated = true;
                }
            } else {
                header_truncated = true;
            }
        }

        let digest = hasher.finalize();
        let actual_hex = format_md5_hex(&digest);
        if !actual_hex.eq_ignore_ascii_case(expected) {
            return Err(InspectError::Md5Mismatch {
                entry: entry_name.to_owned(),
                expected: expected.to_ascii_lowercase(),
                actual: actual_hex,
            });
        }
        bytes_seen = entry_streamed;
    } else {
        let take_cap =
            (header_cap as u64)
                .checked_add(1)
                .ok_or_else(|| InspectError::ZipBombExceeded {
                    entry: entry_name.to_owned(),
                    detail: "G-code header read limit overflow".to_owned(),
                })?;
        entry
            .by_ref()
            .take(take_cap)
            .read_to_end(&mut header_bytes)?;
        if header_bytes.len() > header_cap {
            header_bytes.truncate(header_cap);
            header_truncated = true;
        }
        check_compression_ratio(
            entry_name,
            header_bytes.len() as u64,
            compressed_size,
            limits.max_compression_ratio,
        )?;
        bytes_seen = header_bytes.len() as u64;
    }

    *cumulative_bytes = cumulative_bytes
        .checked_add(header_bytes.len() as u64)
        .ok_or_else(|| InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: "cumulative byte counter overflow".to_owned(),
        })?;
    if *cumulative_bytes > limits.max_cumulative_bytes {
        return Err(InspectError::ZipBombExceeded {
            entry: entry_name.to_owned(),
            detail: format!(
                "cumulative inspector byte budget of {} bytes exceeded",
                limits.max_cumulative_bytes
            ),
        });
    }

    let header_slice = if header_truncated {
        match header_bytes.iter().rposition(|&b| b == b'\n') {
            Some(pos) => &header_bytes[..pos],
            None => &header_bytes[..],
        }
    } else {
        &header_bytes[..]
    };

    let mut info = parse_gcode_header(&String::from_utf8_lossy(header_slice));
    info.bytes_seen = bytes_seen;
    Ok(info)
}

fn format_md5_hex(digest: &[u8]) -> String {
    let mut hex = String::with_capacity(MD5_HEX_LEN);
    for &byte in digest {
        hex.push(HEX_DIGITS[usize::from(byte >> 4)] as char);
        hex.push(HEX_DIGITS[usize::from(byte & 0x0F)] as char);
    }
    hex
}

fn parse_md5_file(entry_name: &str, bytes: &[u8]) -> Result<String, InspectError> {
    let text = std::str::from_utf8(bytes).map_err(|err| InspectError::MalformedMetadata {
        entry: entry_name.to_owned(),
        detail: format!("non-UTF-8 MD5 entry: {err}"),
    })?;
    let token = text
        .split_whitespace()
        .next()
        .ok_or_else(|| InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: "empty MD5 file".to_owned(),
        })?;
    if token.len() != MD5_HEX_LEN || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: format!("invalid 32-hex MD5 digest: '{token}'"),
        });
    }
    Ok(token.to_ascii_lowercase())
}

fn parse_gcode_header(header: &str) -> GcodeHeaderInfo {
    let mut info = GcodeHeaderInfo::default();
    let mut fallback_layers: Option<u32> = None;

    for raw_line in header.lines() {
        let line = raw_line.trim();
        let Some(comment) = line.strip_prefix(';') else {
            continue;
        };
        let comment = comment.trim();
        let lower = comment.to_ascii_lowercase();

        if let Some(rest) = lower.strip_prefix("total layer number:") {
            if let Ok(n) = rest.trim().parse::<u32>() {
                info.layer_count = Some(n);
            }
        } else if let Some(rest) = lower.strip_prefix("total layers count =") {
            if let Ok(n) = rest.trim().parse::<u32>() {
                fallback_layers = Some(n);
            }
        } else if info.nozzle_temp_c.is_none()
            && let Some(rest) = lower
                .strip_prefix("nozzle_temperature =")
                .or_else(|| lower.strip_prefix("nozzle_temperature:"))
        {
            info.nozzle_temp_c = parse_first_f64(rest);
        } else if info.bed_temp_c.is_none()
            && let Some(rest) = lower
                .strip_prefix("bed_temperature =")
                .or_else(|| lower.strip_prefix("bed_temperature:"))
                .or_else(|| lower.strip_prefix("hot_plate_temp ="))
        {
            info.bed_temp_c = parse_first_f64(rest);
        } else if info.estimated_secs.is_none()
            && let Some(rest) = lower
                .strip_prefix("estimated printing time (normal mode) =")
                .or_else(|| lower.strip_prefix("total estimated time:"))
        {
            info.estimated_secs = parse_duration_comment_secs(rest);
        }
    }

    if info.layer_count.is_none() {
        info.layer_count = fallback_layers;
    }

    info
}

fn parse_first_f64(raw: &str) -> Option<f64> {
    raw.split([',', ';'])
        .next()
        .and_then(|part| part.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
}

fn parse_duration_comment_secs(raw: &str) -> Option<u64> {
    let mut total: u64 = 0;
    let mut matched = false;
    for raw_token in raw.split_whitespace() {
        let token = raw_token.trim_matches(|c: char| matches!(c, ',' | ';'));
        if let Some(d) = token.strip_suffix('d').and_then(|v| v.parse::<u64>().ok()) {
            total = total.checked_add(d.checked_mul(SECS_PER_DAY)?)?;
            matched = true;
        } else if let Some(h) = token.strip_suffix('h').and_then(|v| v.parse::<u64>().ok()) {
            total = total.checked_add(h.checked_mul(SECS_PER_HOUR)?)?;
            matched = true;
        } else if let Some(m) = token.strip_suffix('m').and_then(|v| v.parse::<u64>().ok()) {
            total = total.checked_add(m.checked_mul(SECS_PER_MINUTE)?)?;
            matched = true;
        } else if let Some(s) = token.strip_suffix('s').and_then(|v| v.parse::<u64>().ok()) {
            total = total.checked_add(s)?;
            matched = true;
        }
    }
    matched.then_some(total)
}

fn validate_png_header(entry_name: &str, bytes: &[u8]) -> Result<(u32, u32), InspectError> {
    if bytes.len() < MIN_PNG_IHDR_TOTAL_BYTES {
        return Err(InspectError::InvalidPng {
            entry: entry_name.to_owned(),
            detail: format!(
                "PNG truncated ({} bytes, need at least {MIN_PNG_IHDR_TOTAL_BYTES})",
                bytes.len()
            ),
        });
    }

    if bytes[..8] != PNG_SIGNATURE {
        return Err(InspectError::InvalidPng {
            entry: entry_name.to_owned(),
            detail: "invalid PNG magic signature".to_owned(),
        });
    }

    let ihdr_len = u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
    if ihdr_len != PNG_IHDR_PAYLOAD_LEN || &bytes[12..16] != b"IHDR" {
        return Err(InspectError::InvalidPng {
            entry: entry_name.to_owned(),
            detail: "missing or malformed IHDR chunk".to_owned(),
        });
    }

    let width = u32::from_be_bytes([bytes[16], bytes[17], bytes[18], bytes[19]]);
    let height = u32::from_be_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]);
    if width == 0 || height == 0 || width > MAX_PNG_DIMENSION || height > MAX_PNG_DIMENSION {
        return Err(InspectError::InvalidPng {
            entry: entry_name.to_owned(),
            detail: format!(
                "PNG dimensions {width}x{height} outside valid 1..={MAX_PNG_DIMENSION} bounds"
            ),
        });
    }

    Ok((width, height))
}

pub(crate) fn collect_xml_attrs(
    entry_name: &str,
    elem: &BytesStart<'_>,
) -> Result<HashMap<String, String>, InspectError> {
    let mut attrs = HashMap::new();
    for attr_res in elem.attributes() {
        let attr = attr_res.map_err(|err| InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: format!("malformed XML attribute: {err}"),
        })?;
        let key = attr.key.as_ref().to_owned();
        let val = attr
            .normalized_value(quick_xml::XmlVersion::Explicit1_0)
            .map_err(|err| InspectError::MalformedMetadata {
                entry: entry_name.to_owned(),
                detail: format!("invalid XML attribute value for '{key}': {err}"),
            })?
            .into_owned();
        attrs.insert(key, val);
    }
    Ok(attrs)
}

fn parse_bool_attr(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn parse_slice_info_xml(
    entry_name: &str,
    bytes: &[u8],
    manifest: &mut SlicedArchiveManifest,
) -> Result<(), InspectError> {
    let mut reader = XmlReader::from_reader(bytes);
    let mut buf = Vec::new();
    let mut tag_stack: Vec<String> = Vec::new();
    let mut seen_plate_indices: HashSet<u32> = HashSet::new();
    let mut in_header = false;
    let mut current_plate: Option<SlicedPlateManifest> = None;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(InspectError::XmlEntityForbidden {
                    entry: entry_name.to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag_stack.len() >= MAX_XML_DEPTH {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: format!("XML nesting depth exceeds maximum {MAX_XML_DEPTH}"),
                    });
                }
                tag_stack.push(tag.clone());
                match tag.as_str() {
                    "header" => in_header = true,
                    "plate" => {
                        if current_plate.is_some() {
                            return Err(InspectError::MalformedMetadata {
                                entry: entry_name.to_owned(),
                                detail: "nested <plate> element rejected".to_owned(),
                            });
                        }
                        current_plate = Some(SlicedPlateManifest::default());
                    }
                    other => dispatch_slice_info_leaf(
                        entry_name,
                        other,
                        e,
                        in_header,
                        manifest,
                        current_plate.as_mut(),
                    )?,
                }
            }
            Ok(Event::Empty(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag == "plate" {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: "empty <plate/> missing positive <metadata key=\"index\"/>"
                            .to_owned(),
                    });
                }
                dispatch_slice_info_leaf(
                    entry_name,
                    tag.as_str(),
                    e,
                    in_header,
                    manifest,
                    current_plate.as_mut(),
                )?;
            }
            Ok(Event::End(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag_stack.pop().as_deref() != Some(tag.as_str()) {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: format!("mismatched XML closing tag '</{tag}>'"),
                    });
                }
                match tag.as_str() {
                    "header" => in_header = false,
                    "plate" => {
                        if let Some(plate) = current_plate.take() {
                            if plate.index == 0 {
                                return Err(InspectError::MalformedMetadata {
                                    entry: entry_name.to_owned(),
                                    detail: "plate missing positive <metadata key=\"index\"/>"
                                        .to_owned(),
                                });
                            }
                            if !seen_plate_indices.insert(plate.index) {
                                return Err(InspectError::MalformedMetadata {
                                    entry: entry_name.to_owned(),
                                    detail: format!("duplicate plate index {}", plate.index),
                                });
                            }
                            manifest.plates.push(plate);
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(InspectError::MalformedMetadata {
                    entry: entry_name.to_owned(),
                    detail: format!("XML parse error: {err}"),
                });
            }
        }
        buf.clear();
    }

    if !tag_stack.is_empty() {
        return Err(InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: format!("truncated XML: unclosed tags {tag_stack:?}"),
        });
    }

    Ok(())
}

fn dispatch_slice_info_leaf(
    entry_name: &str,
    tag: &str,
    elem: &BytesStart<'_>,
    in_header: bool,
    manifest: &mut SlicedArchiveManifest,
    current_plate: Option<&mut SlicedPlateManifest>,
) -> Result<(), InspectError> {
    match tag {
        "header_item" if in_header => apply_header_item(entry_name, elem, manifest),
        "metadata" => {
            if let Some(plate) = current_plate {
                apply_plate_metadata(entry_name, elem, plate)?;
            }
            Ok(())
        }
        "object" => {
            if let Some(plate) = current_plate {
                apply_plate_object(entry_name, elem, plate)?;
            }
            Ok(())
        }
        "filament" => {
            if let Some(plate) = current_plate {
                apply_plate_filament(entry_name, elem, plate)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn apply_header_item(
    entry_name: &str,
    elem: &BytesStart<'_>,
    manifest: &mut SlicedArchiveManifest,
) -> Result<(), InspectError> {
    let attrs = collect_xml_attrs(entry_name, elem)?;
    if let (Some(key), Some(value)) = (attrs.get("key"), attrs.get("value")) {
        match key.as_str() {
            "X-BBL-Client-Type" => manifest.client_type = Some(value.clone()),
            "X-BBL-Client-Version" => manifest.client_version = Some(value.clone()),
            _ => {}
        }
    }
    Ok(())
}

fn apply_plate_metadata(
    entry_name: &str,
    elem: &BytesStart<'_>,
    plate: &mut SlicedPlateManifest,
) -> Result<(), InspectError> {
    let attrs = collect_xml_attrs(entry_name, elem)?;
    if let (Some(key), Some(value)) = (attrs.get("key"), attrs.get("value")) {
        match key.as_str() {
            "index" => {
                let idx =
                    value
                        .trim()
                        .parse::<u32>()
                        .map_err(|_| InspectError::MalformedMetadata {
                            entry: entry_name.to_owned(),
                            detail: format!("invalid plate index value '{value}'"),
                        })?;
                if idx == 0 {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: "plate index must be >= 1".to_owned(),
                    });
                }
                plate.index = idx;
            }
            "printer_model_id" => plate.printer_model_id = Some(value.clone()),
            "nozzle_diameters" => {
                plate.nozzle_diameters = value
                    .split([',', ';'])
                    .filter_map(|s| s.trim().parse::<f64>().ok())
                    .filter(|v| v.is_finite() && *v > 0.0)
                    .collect();
            }
            "prediction" => {
                plate.prediction_secs = value.trim().parse::<u64>().ok();
            }
            "weight" => {
                plate.weight_grams = value
                    .trim()
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite() && *v >= 0.0);
            }
            "support_used" => plate.support_used = parse_bool_attr(value),
            "outside" => plate.outside = parse_bool_attr(value),
            _ => {}
        }
    }
    Ok(())
}

fn apply_plate_object(
    entry_name: &str,
    elem: &BytesStart<'_>,
    plate: &mut SlicedPlateManifest,
) -> Result<(), InspectError> {
    let attrs = collect_xml_attrs(entry_name, elem)?;
    let identify_id = attrs.get("identify_id").cloned().unwrap_or_default();
    let name = attrs.get("name").cloned().unwrap_or_default();
    let skipped = attrs
        .get("skipped")
        .and_then(|v| parse_bool_attr(v))
        .unwrap_or(false);
    plate.objects.push(PlateObject {
        identify_id,
        name,
        skipped,
    });
    Ok(())
}

fn apply_plate_filament(
    entry_name: &str,
    elem: &BytesStart<'_>,
    plate: &mut SlicedPlateManifest,
) -> Result<(), InspectError> {
    let attrs = collect_xml_attrs(entry_name, elem)?;
    let Some(id) = attrs.get("id").and_then(|v| v.trim().parse::<u32>().ok()) else {
        return Ok(());
    };
    if id == SENTINEL_UNUSED_FILAMENT_ID {
        return Ok(());
    }
    plate.filaments.push(FilamentUsage {
        id,
        tray_info_idx: attrs.get("tray_info_idx").cloned(),
        filament_type: attrs.get("type").cloned(),
        color: attrs.get("color").cloned(),
        used_m: attrs
            .get("used_m")
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0),
        used_g: attrs
            .get("used_g")
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v >= 0.0),
        group_id: attrs.get("group_id").cloned(),
        nozzle_diameter: attrs
            .get("nozzle_diameter")
            .and_then(|v| v.trim().parse::<f64>().ok())
            .filter(|v| v.is_finite() && *v > 0.0),
        volume_type: attrs.get("volume_type").cloned(),
        used_for_object: attrs
            .get("used_for_object")
            .and_then(|v| parse_bool_attr(v)),
        used_for_support: attrs
            .get("used_for_support")
            .and_then(|v| parse_bool_attr(v)),
    });
    Ok(())
}

fn parse_project_settings_json(
    entry_name: &str,
    bytes: &[u8],
) -> Result<ProjectSettingsSummary, InspectError> {
    let root: JsonValue =
        serde_json::from_slice(bytes).map_err(|err| InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: format!("JSON parse error: {err}"),
        })?;

    let obj = root
        .as_object()
        .ok_or_else(|| InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: "project_settings.config root must be a JSON object".to_owned(),
        })?;

    Ok(ProjectSettingsSummary {
        printer_model: json_string(obj, "printer_model"),
        curr_bed_type: json_string(obj, "curr_bed_type"),
        printable_height_mm: json_f64(obj, "printable_height"),
        nozzle_diameters: json_f64_vec(obj, "nozzle_diameter"),
        nozzle_temperatures_c: json_f64_vec(obj, "nozzle_temperature"),
        nozzle_temperatures_initial_layer_c: json_f64_vec(obj, "nozzle_temperature_initial_layer"),
        hot_plate_temps_c: json_f64_vec(obj, "hot_plate_temp"),
        textured_plate_temps_c: json_f64_vec(obj, "textured_plate_temp"),
        cool_plate_temps_c: json_f64_vec(obj, "cool_plate_temp"),
        eng_plate_temps_c: json_f64_vec(obj, "eng_plate_temp"),
        filament_types: json_string_vec(obj, "filament_type"),
        filament_colours: json_string_vec(obj, "filament_colour"),
    })
}

fn json_string(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Option<String> {
    match obj.get(key)? {
        JsonValue::String(s) => Some(s.clone()),
        JsonValue::Array(arr) => arr.first().and_then(JsonValue::as_str).map(str::to_owned),
        _ => None,
    }
}

fn parse_json_value_f64(val: &JsonValue) -> Option<f64> {
    match val {
        JsonValue::Number(n) => n.as_f64().filter(|v| v.is_finite()),
        JsonValue::String(s) => s.trim().parse::<f64>().ok().filter(|v| v.is_finite()),
        _ => None,
    }
}

fn json_f64(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Option<f64> {
    match obj.get(key)? {
        JsonValue::Array(arr) => arr.first().and_then(parse_json_value_f64),
        other => parse_json_value_f64(other),
    }
}

fn json_f64_vec(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Vec<f64> {
    match obj.get(key) {
        Some(JsonValue::Array(arr)) => arr.iter().filter_map(parse_json_value_f64).collect(),
        Some(other) => parse_json_value_f64(other).into_iter().collect(),
        None => Vec::new(),
    }
}

fn json_string_vec(obj: &serde_json::Map<String, JsonValue>, key: &str) -> Vec<String> {
    match obj.get(key) {
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        Some(JsonValue::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

#[derive(Default)]
struct ModelSettingsState {
    current_object_id: Option<String>,
    current_object_name: Option<String>,
    current_part_id: Option<String>,
    current_part_name: Option<String>,
    in_plate: bool,
    in_model_instance: bool,
    current_plate_id: Option<u32>,
    bindings: Vec<ModelExtruderBinding>,
    object_names: HashMap<String, String>,
    object_plate_map: HashMap<String, u32>,
}

impl ModelSettingsState {
    fn apply_metadata(
        &mut self,
        entry_name: &str,
        elem: &BytesStart<'_>,
    ) -> Result<(), InspectError> {
        let attrs = collect_xml_attrs(entry_name, elem)?;
        let (Some(key), Some(value)) = (attrs.get("key"), attrs.get("value")) else {
            return Ok(());
        };

        if key == "name" {
            if self.current_part_id.is_some() {
                self.current_part_name = Some(value.clone());
            } else if let Some(obj_id) = self.current_object_id.as_deref() {
                self.current_object_name = Some(value.clone());
                self.object_names.insert(obj_id.to_owned(), value.clone());
            }
        } else if key == "extruder"
            && let (Some(obj_id), Ok(extruder)) = (
                self.current_object_id.as_deref(),
                value.trim().parse::<u32>(),
            )
        {
            self.bindings.push(ModelExtruderBinding {
                object_id: obj_id.to_owned(),
                object_name: self
                    .current_part_name
                    .clone()
                    .or_else(|| self.current_object_name.clone()),
                part_id: self.current_part_id.clone(),
                plate_index: None,
                extruder,
            });
        } else if self.in_plate && !self.in_model_instance && key == "plater_id" {
            self.current_plate_id = value.trim().parse::<u32>().ok();
        } else if self.in_plate
            && self.in_model_instance
            && key == "object_id"
            && let Some(plate_idx) = self.current_plate_id
        {
            self.object_plate_map.insert(value.clone(), plate_idx);
        }

        Ok(())
    }
}

fn parse_model_settings_xml(
    entry_name: &str,
    bytes: &[u8],
) -> Result<Vec<ModelExtruderBinding>, InspectError> {
    let mut reader = XmlReader::from_reader(bytes);
    let mut buf = Vec::new();
    let mut tag_stack: Vec<String> = Vec::new();
    let mut state = ModelSettingsState::default();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(InspectError::XmlEntityForbidden {
                    entry: entry_name.to_owned(),
                });
            }
            Ok(Event::Start(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag_stack.len() >= MAX_XML_DEPTH {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: format!("XML nesting depth exceeds maximum {MAX_XML_DEPTH}"),
                    });
                }
                tag_stack.push(tag.clone());
                match tag.as_str() {
                    "object" => {
                        let attrs = collect_xml_attrs(entry_name, e)?;
                        state.current_object_id = attrs.get("id").cloned();
                    }
                    "part" => {
                        let attrs = collect_xml_attrs(entry_name, e)?;
                        state.current_part_id = attrs.get("id").cloned();
                    }
                    "plate" => {
                        state.in_plate = true;
                        state.current_plate_id = None;
                    }
                    "model_instance" if state.in_plate => {
                        state.in_model_instance = true;
                    }
                    "metadata" => state.apply_metadata(entry_name, e)?,
                    _ => {}
                }
            }
            Ok(Event::Empty(ref e)) => {
                if e.name().as_ref() == "metadata" {
                    state.apply_metadata(entry_name, e)?;
                }
            }
            Ok(Event::End(ref e)) => {
                let tag = e.name().as_ref().to_owned();
                if tag_stack.pop().as_deref() != Some(tag.as_str()) {
                    return Err(InspectError::MalformedMetadata {
                        entry: entry_name.to_owned(),
                        detail: format!("mismatched XML closing tag '</{tag}>'"),
                    });
                }
                match tag.as_str() {
                    "object" => {
                        state.current_object_id = None;
                        state.current_object_name = None;
                        state.current_part_id = None;
                        state.current_part_name = None;
                    }
                    "part" => {
                        state.current_part_id = None;
                        state.current_part_name = None;
                    }
                    "model_instance" => state.in_model_instance = false,
                    "plate" => {
                        state.in_plate = false;
                        state.in_model_instance = false;
                        state.current_plate_id = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(err) => {
                return Err(InspectError::MalformedMetadata {
                    entry: entry_name.to_owned(),
                    detail: format!("XML parse error: {err}"),
                });
            }
        }
        buf.clear();
    }

    if !tag_stack.is_empty() {
        return Err(InspectError::MalformedMetadata {
            entry: entry_name.to_owned(),
            detail: format!("truncated XML: unclosed tags {tag_stack:?}"),
        });
    }

    for binding in &mut state.bindings {
        if binding.object_name.is_none()
            && let Some(name) = state.object_names.get(&binding.object_id)
        {
            binding.object_name = Some(name.clone());
        }
        if binding.plate_index.is_none()
            && let Some(&plate_idx) = state.object_plate_map.get(&binding.object_id)
        {
            binding.plate_index = Some(plate_idx);
        }
    }

    Ok(state.bindings)
}
