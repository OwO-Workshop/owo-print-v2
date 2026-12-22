// SPDX-License-Identifier: Apache-2.0

//! Deterministic macOS (`aarch64-apple-darwin`) slicer binary discovery and validation.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::slicer::error::SlicerError;

pub const ENV_SLICER_BIN: &str = "OWO_PRINT_SLICER_BIN";
const ORCA_BUNDLE_REL_PATH: &str = "OrcaSlicer.app/Contents/MacOS/OrcaSlicer";
const BAMBU_BUNDLE_REL_PATH: &str = "BambuStudio.app/Contents/MacOS/BambuStudio";
const SYSTEM_APPLICATIONS_DIR: &str = "/Applications";
const UNIX_EXEC_BIT_MASK: u32 = 0o111;
const UNIX_WORLD_WRITE_MASK: u32 = 0o002;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SlicerKind {
    #[default]
    Auto,
    OrcaSlicer,
    BambuStudio,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlicerBinary {
    pub kind: SlicerKind,
    pub path: PathBuf,
}

pub(crate) fn has_control_or_nul(raw: &OsStr) -> bool {
    raw.as_encoded_bytes()
        .iter()
        .any(|&b| b <= 0x1F || b == 0x7F)
}

fn is_bidi_format(c: char) -> bool {
    matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

pub(crate) fn has_control_or_bidi(s: &str) -> bool {
    s.chars().any(|c| c.is_control() || is_bidi_format(c))
}

fn infer_kind_from_path(path: &Path) -> SlicerKind {
    let lower = path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.contains("orca") {
        SlicerKind::OrcaSlicer
    } else if lower.contains("bambu") {
        SlicerKind::BambuStudio
    } else {
        SlicerKind::Auto
    }
}

pub fn validate_slicer_executable(path: &Path) -> Result<PathBuf, SlicerError> {
    if path.as_os_str().is_empty() {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: "slicer binary path must not be empty".to_owned(),
        });
    }

    if has_control_or_nul(path.as_os_str()) {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: "slicer binary path contains NUL or control characters".to_owned(),
        });
    }

    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: "slicer binary path must not contain '..' traversal".to_owned(),
        });
    }

    let leaf_meta = fs::symlink_metadata(path).map_err(|err| SlicerError::InvalidPath {
        path: path.to_path_buf(),
        reason: format!("unable to inspect slicer binary: {err}"),
    })?;
    if leaf_meta.file_type().is_symlink() {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: "slicer binary path must not be a symlink".to_owned(),
        });
    }

    let canonical = fs::canonicalize(path).map_err(|err| SlicerError::InvalidPath {
        path: path.to_path_buf(),
        reason: format!("unable to canonicalize slicer binary: {err}"),
    })?;

    let meta = fs::metadata(&canonical).map_err(|err| SlicerError::InvalidPath {
        path: canonical.clone(),
        reason: format!("unable to stat slicer binary: {err}"),
    })?;

    if !meta.is_file() {
        return Err(SlicerError::InvalidPath {
            path: canonical,
            reason: "slicer binary path is not a regular file".to_owned(),
        });
    }

    let mode = meta.permissions().mode();
    if mode & UNIX_EXEC_BIT_MASK == 0 {
        return Err(SlicerError::InvalidPath {
            path: canonical,
            reason: "slicer binary is not executable".to_owned(),
        });
    }

    if mode & UNIX_WORLD_WRITE_MASK != 0 {
        return Err(SlicerError::InvalidPath {
            path: canonical,
            reason: "slicer binary must not be world-writable".to_owned(),
        });
    }

    let parent = canonical.parent().ok_or_else(|| SlicerError::InvalidPath {
        path: canonical.clone(),
        reason: "slicer binary has no parent directory".to_owned(),
    })?;

    let parent_meta = fs::metadata(parent).map_err(|err| SlicerError::InvalidPath {
        path: parent.to_path_buf(),
        reason: format!("unable to stat slicer parent directory: {err}"),
    })?;

    if parent_meta.permissions().mode() & UNIX_WORLD_WRITE_MASK != 0 {
        return Err(SlicerError::InvalidPath {
            path: canonical,
            reason: "slicer binary parent directory must not be world-writable".to_owned(),
        });
    }

    Ok(canonical)
}

fn resolve_override(kind: SlicerKind, path: &Path) -> Result<SlicerBinary, SlicerError> {
    let canonical = validate_slicer_executable(path)?;
    let resolved_kind = match kind {
        SlicerKind::Auto => infer_kind_from_path(&canonical),
        explicit => explicit,
    };
    Ok(SlicerBinary {
        kind: resolved_kind,
        path: canonical,
    })
}

pub fn discover_slicer(
    kind: SlicerKind,
    explicit_path: Option<&Path>,
) -> Result<SlicerBinary, SlicerError> {
    let env_override = std::env::var_os(ENV_SLICER_BIN);
    let user_apps_dir = std::env::var_os("HOME").and_then(|raw_home| {
        let home = PathBuf::from(&raw_home);
        if raw_home.is_empty()
            || !home.is_absolute()
            || has_control_or_nul(&raw_home)
            || home.components().any(|c| matches!(c, Component::ParentDir))
        {
            return None;
        }
        Some(home.join("Applications"))
    });
    discover_slicer_with(
        kind,
        explicit_path,
        env_override.as_deref(),
        Path::new(SYSTEM_APPLICATIONS_DIR),
        user_apps_dir.as_deref(),
    )
}

pub fn discover_slicer_with(
    kind: SlicerKind,
    explicit_path: Option<&Path>,
    env_override: Option<&OsStr>,
    system_apps_dir: &Path,
    user_apps_dir: Option<&Path>,
) -> Result<SlicerBinary, SlicerError> {
    if let Some(path) = explicit_path {
        return resolve_override(kind, path);
    }

    if let Some(raw_env) = env_override {
        return resolve_override(kind, Path::new(raw_env));
    }

    let mut candidates: Vec<(SlicerKind, PathBuf)> = Vec::with_capacity(4);
    let push_kind = |candidate_kind: SlicerKind,
                     rel_path: &str,
                     list: &mut Vec<(SlicerKind, PathBuf)>| {
        list.push((candidate_kind, system_apps_dir.join(rel_path)));
        if let Some(user_root) = user_apps_dir {
            list.push((candidate_kind, user_root.join(rel_path)));
        }
    };

    match kind {
        // Both Auto and OrcaSlicer prefer OrcaSlicer across system/user apps and
        // fall back cleanly to BambuStudio when OrcaSlicer is absent.
        SlicerKind::Auto | SlicerKind::OrcaSlicer => {
            push_kind(SlicerKind::OrcaSlicer, ORCA_BUNDLE_REL_PATH, &mut candidates);
            push_kind(
                SlicerKind::BambuStudio,
                BAMBU_BUNDLE_REL_PATH,
                &mut candidates,
            );
        }
        SlicerKind::BambuStudio => {
            push_kind(
                SlicerKind::BambuStudio,
                BAMBU_BUNDLE_REL_PATH,
                &mut candidates,
            );
        }
    }

    let mut searched = Vec::with_capacity(candidates.len());
    for (candidate_kind, candidate_path) in candidates {
        searched.push(candidate_path.clone());
        match fs::symlink_metadata(&candidate_path) {
            Ok(_) => {
                let canonical = validate_slicer_executable(&candidate_path)?;
                return Ok(SlicerBinary {
                    kind: candidate_kind,
                    path: canonical,
                });
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(SlicerError::InvalidPath {
                    path: candidate_path,
                    reason: format!("unable to inspect slicer candidate: {err}"),
                });
            }
        }
    }

    Err(SlicerError::BinaryNotFound { searched })
}
