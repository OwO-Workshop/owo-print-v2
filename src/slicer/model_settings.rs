// SPDX-License-Identifier: Apache-2.0

//! Per-part filament assignment for multi-body `.3mf` inputs.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::str::FromStr;

use quick_xml::Reader;
use quick_xml::escape::escape;
use quick_xml::events::{BytesStart, Event};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

use crate::slicer::discovery::has_control_or_bidi;
use crate::slicer::error::{PlateError, SlicerError};
use crate::slicer::inspect::{
    InspectOptions, MAX_ARCHIVE_FILE_BYTES, collect_xml_attrs, inspect_3mf_with_options,
};

pub const MAX_PART_FILAMENT: u32 = 32;
const MAX_OBJECT_NAME_LEN: usize = 256;
const MODEL_SETTINGS_ENTRY: &str = "Metadata/model_settings.config";
const MODEL_ENTRY: &str = "3D/3dmodel.model";
const MAX_MODEL_BYTES: u64 = MAX_ARCHIVE_FILE_BYTES;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartFilament {
    pub object: String,
    pub filament: u32,
}

impl FromStr for PartFilament {
    type Err = PlateError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let bad = |detail: &str| PlateError::PartFilament {
            detail: format!("'{raw}': {detail}"),
        };
        let (object, filament) = raw
            .rsplit_once('=')
            .ok_or_else(|| bad("expected <object>=<filament>"))?;
        if object.trim().is_empty()
            || object.len() > MAX_OBJECT_NAME_LEN
            || has_control_or_bidi(object)
        {
            return Err(bad(
                "object name must be 1..=256 bytes without control or bidi characters",
            ));
        }
        let filament = filament
            .parse::<u32>()
            .ok()
            .filter(|f| (1..=MAX_PART_FILAMENT).contains(f))
            .ok_or_else(|| bad(&format!("filament must be 1..={MAX_PART_FILAMENT}")))?;
        Ok(Self {
            object: object.to_owned(),
            filament,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildObject {
    pub id: u32,
    pub name: String,
}

pub fn model_settings_config(assignments: &[(BuildObject, u32)]) -> Result<String, PlateError> {
    let mut seen = HashSet::new();
    let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config>\n");
    for (object, filament) in assignments {
        if !(1..=MAX_PART_FILAMENT).contains(filament) {
            return Err(PlateError::PartFilament {
                detail: format!(
                    "object {}: filament {filament} is not 1..={MAX_PART_FILAMENT}",
                    object.id
                ),
            });
        }
        if !seen.insert(object.id) {
            return Err(PlateError::PartFilament {
                detail: format!("object {} is assigned twice", object.id),
            });
        }
        xml.push_str(&format!(
            "  <object id=\"{}\">\n    <metadata key=\"name\" value=\"{}\"/>\n    <metadata key=\"extruder\" value=\"{filament}\"/>\n  </object>\n",
            object.id,
            escape(object.name.as_str()),
        ));
    }
    xml.push_str("</config>\n");
    Ok(xml)
}

fn archive_error(path: &Path, detail: impl std::fmt::Display) -> PlateError {
    PlateError::PartFilament {
        detail: format!("{}: {detail}", path.display()),
    }
}

pub(crate) fn audit_3mf(model_3mf: &Path) -> Result<(), PlateError> {
    let audit = InspectOptions {
        verify_md5: false,
        extract_thumbnails: false,
        ..InspectOptions::default()
    };
    inspect_3mf_with_options(model_3mf, &audit).map_err(SlicerError::from)?;
    Ok(())
}

pub fn build_objects(model_3mf: &Path) -> Result<Vec<BuildObject>, PlateError> {
    audit_3mf(model_3mf)?;

    let file = File::open(model_3mf).map_err(|source| PlateError::Io {
        path: model_3mf.to_path_buf(),
        source,
    })?;
    let mut archive = ZipArchive::new(file).map_err(|e| archive_error(model_3mf, e))?;
    let entry = archive
        .by_name(MODEL_ENTRY)
        .map_err(|e| archive_error(model_3mf, format!("{MODEL_ENTRY}: {e}")))?;
    let mut reader = Reader::from_reader(BufReader::new(entry.take(MAX_MODEL_BYTES + 1)));
    let mut buf = Vec::new();
    let mut names: HashMap<u32, String> = HashMap::new();
    let mut items: Vec<u32> = Vec::new();
    let mut in_build = false;
    loop {
        let event = reader
            .read_event_into(&mut buf)
            .map_err(|e| archive_error(model_3mf, format!("{MODEL_ENTRY}: {e}")))?;
        match event {
            Event::DocType(_) => {
                return Err(archive_error(model_3mf, "DOCTYPE is not allowed"));
            }
            Event::Start(ref e) | Event::Empty(ref e) => match e.name().as_ref() {
                "object" => {
                    let attrs = attrs_of(model_3mf, e)?;
                    let id = numeric(model_3mf, &attrs, "object", "id")?;
                    let name = attrs.get("name").cloned().unwrap_or_default();
                    if names.insert(id, name).is_some() {
                        return Err(archive_error(model_3mf, format!("object id {id} repeats")));
                    }
                }
                "build" => in_build = matches!(event, Event::Start(_)),
                "item" if in_build => {
                    let attrs = attrs_of(model_3mf, e)?;
                    items.push(numeric(model_3mf, &attrs, "item", "objectid")?);
                }
                _ => {}
            },
            Event::End(ref e) if e.name().as_ref() == "build" => in_build = false,
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    if reader.buffer_position() > MAX_MODEL_BYTES {
        return Err(archive_error(
            model_3mf,
            format!("{MODEL_ENTRY} exceeds {MAX_MODEL_BYTES} bytes"),
        ));
    }
    items
        .into_iter()
        .map(|id| {
            let name = names.get(&id).cloned().ok_or_else(|| {
                archive_error(model_3mf, format!("build item names unknown object {id}"))
            })?;
            Ok(BuildObject { id, name })
        })
        .collect()
}

fn attrs_of(path: &Path, elem: &BytesStart<'_>) -> Result<HashMap<String, String>, PlateError> {
    collect_xml_attrs(MODEL_ENTRY, elem).map_err(|e| archive_error(path, e))
}

fn numeric(
    path: &Path,
    attrs: &HashMap<String, String>,
    tag: &str,
    key: &str,
) -> Result<u32, PlateError> {
    attrs
        .get(key)
        .and_then(|v| v.trim().parse().ok())
        .ok_or_else(|| archive_error(path, format!("<{tag}> needs a numeric {key}")))
}

pub fn stage_with_model_settings(
    model_3mf: &Path,
    dest: &Path,
    model_settings_xml: &str,
) -> Result<(), PlateError> {
    let io = |path: &Path| {
        let path = path.to_path_buf();
        move |source| PlateError::Io { path, source }
    };
    audit_3mf(model_3mf)?;
    let mut archive = ZipArchive::new(File::open(model_3mf).map_err(io(model_3mf))?)
        .map_err(|e| archive_error(model_3mf, e))?;
    let out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dest)
        .map_err(io(dest))?;
    let mut writer = ZipWriter::new(out);
    let copied = (0..archive.len()).try_for_each(|i| {
        let entry = archive
            .by_index_raw(i)
            .map_err(|e| archive_error(model_3mf, e))?;
        let name = entry.name().map_err(|e| archive_error(model_3mf, e))?;
        if name.eq_ignore_ascii_case(MODEL_SETTINGS_ENTRY) {
            return Err(archive_error(
                model_3mf,
                "already has Metadata/model_settings.config; per-part filaments need a plain .3mf",
            ));
        }
        writer
            .raw_copy_file(entry)
            .map_err(|e| archive_error(dest, e))
    });
    let written = copied.and_then(|()| {
        let options = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
        writer
            .start_file(MODEL_SETTINGS_ENTRY, options)
            .map_err(|e| archive_error(dest, e))?;
        writer
            .write_all(model_settings_xml.as_bytes())
            .map_err(io(dest))?;
        writer.finish().map_err(|e| archive_error(dest, e))?;
        Ok(())
    });
    written.map_err(|err| match fs::remove_file(dest) {
        Ok(()) => err,
        Err(cleanup) => PlateError::Io {
            path: dest.to_path_buf(),
            source: cleanup,
        },
    })
}
