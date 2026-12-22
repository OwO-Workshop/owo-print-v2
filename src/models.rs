// SPDX-License-Identifier: Apache-2.0

//! Local 3D model library (`~/.owo/products/print/models/`):
//! - Created on startup if missing (`0700` on Unix).
//! - Flat or 1-level subdirectories only; `.stl` / `.3mf` / `.step` only; rejects symlinks.
//! - Seeds a minimal valid starter `3DBenchy.stl` once if absent (never overwrites user files).
//! - Case-insensitive token matching via `list_models(query: Option<&str>)`.

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::core::error::PrintError;

/// Relative path under `$OWO_HOME` (or `~/.owo`) for the local model library.
pub const DEFAULT_MODELS_REL_PATH: &str = "products/print/models";

/// Starter Benchy filename seeded once when absent.
pub const STARTER_BENCHY_FILENAME: &str = "3DBenchy.stl";

/// Bundled minimal valid ASCII STL for `3DBenchy.stl`.
pub const STARTER_BENCHY_STL: &[u8] = include_bytes!("../assets/3DBenchy.stl");

/// Allowed model file extensions (lowercase, without leading dot).
pub const ALLOWED_MODEL_EXTENSIONS: [&str; 3] = ["stl", "3mf", "step"];

/// Metadata for a single discovered local 3D model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelEntry {
    /// Display name (relative path from the models root, e.g. `"3DBenchy.stl"` or `"boats/benchy.3mf"`).
    pub name: String,
    /// Absolute path to the regular non-symlink model file.
    pub path: PathBuf,
    /// Lowercase file extension (`"stl"`, `"3mf"`, or `"step"`).
    pub format: String,
    /// File size in bytes.
    pub size_bytes: u64,
}

/// Resolves the default models directory (`$OWO_HOME/products/print/models` or `~/.owo/products/print/models`).
#[must_use]
pub fn default_models_dir() -> Option<PathBuf> {
    if let Some(owo_home) = std::env::var_os("OWO_HOME").filter(|v| !v.is_empty()) {
        return Some(PathBuf::from(owo_home).join(DEFAULT_MODELS_REL_PATH));
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|h| PathBuf::from(h).join(".owo").join(DEFAULT_MODELS_REL_PATH))
}

/// Manages a local directory of printable 3D models.
#[derive(Debug, Clone)]
pub struct ModelLibrary {
    root: PathBuf,
}

impl ModelLibrary {
    /// Initializes the model library at `root`, creating it if missing (`0700`) and seeding
    /// `3DBenchy.stl` once if absent. Rejects symlinked roots.
    pub fn open(root: PathBuf) -> Result<Self, PrintError> {
        ensure_root_dir(&root)?;
        seed_starter_benchy(&root)?;
        Ok(Self { root })
    }

    /// Opens the default `~/.owo/products/print/models/` library.
    pub fn open_default() -> Result<Self, PrintError> {
        let root = default_models_dir().ok_or_else(|| {
            PrintError::ConfigError("cannot resolve models directory: neither OWO_HOME nor HOME is set".to_owned())
        })?;
        Self::open(root)
    }

    /// Returns the root directory of this model library.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Lists models in the library (flat + 1-level subdirs, `.stl`/`.3mf`/`.step`, no symlinks),
    /// optionally filtered by case-insensitive token matching.
    pub fn list_models(&self, query: Option<&str>) -> Result<Vec<ModelEntry>, PrintError> {
        let root_meta = fs::symlink_metadata(&self.root)?;
        if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
            return Err(PrintError::ConfigError(format!(
                "models root '{}' must be a regular directory, not a symlink",
                self.root.display()
            )));
        }

        let mut entries = Vec::new();
        scan_dir(&self.root, &self.root, 0, &mut entries)?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));

        let Some(raw_query) = query else {
            return Ok(entries);
        };
        let tokens = tokenize_query(raw_query);
        if tokens.is_empty() {
            return Ok(entries);
        }

        Ok(entries
            .into_iter()
            .filter(|entry| {
                let haystack = entry.name.to_ascii_lowercase();
                tokens.iter().all(|tok| haystack.contains(tok))
            })
            .collect())
    }
}

fn ensure_root_dir(root: &Path) -> Result<(), PrintError> {
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(PrintError::ConfigError(format!(
                    "models root '{}' must be a regular directory, not a symlink",
                    root.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            let mut builder = DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(root)?;
            Ok(())
        }
        Err(err) => Err(PrintError::Io(err)),
    }
}

fn seed_starter_benchy(root: &Path) -> Result<(), PrintError> {
    let target = root.join(STARTER_BENCHY_FILENAME);
    match fs::symlink_metadata(&target) {
        Ok(_) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&target)
            {
                Ok(mut file) => {
                    file.write_all(STARTER_BENCHY_STL)?;
                    file.sync_all()?;
                    Ok(())
                }
                Err(create_err) if create_err.kind() == io::ErrorKind::AlreadyExists => Ok(()),
                Err(create_err) => Err(PrintError::Io(create_err)),
            }
        }
        Err(err) => Err(PrintError::Io(err)),
    }
}

fn scan_dir(
    root: &Path,
    dir: &Path,
    depth: u8,
    out: &mut Vec<ModelEntry>,
) -> Result<(), PrintError> {
    for entry_res in fs::read_dir(dir)? {
        let entry = entry_res?;
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        // Reject symlinks unconditionally.
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            // Flat (depth 0) + 1-level subdirectories only.
            if depth == 0 {
                scan_dir(root, &path, 1, out)?;
            }
            continue;
        }
        if !meta.is_file() {
            continue;
        }
        let Some(ext) = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
        else {
            continue;
        };
        if !ALLOWED_MODEL_EXTENSIONS.contains(&ext.as_str()) {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        out.push(ModelEntry {
            name: rel,
            path,
            format: ext,
            size_bytes: meta.len(),
        });
    }
    Ok(())
}

fn tokenize_query(raw: &str) -> Vec<String> {
    raw.split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_models_dir(label: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "owo-printd-models-test-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn seeds_starter_benchy_once_and_resolves_query_without_overwriting() -> Result<(), PrintError> {
        let root = temp_models_dir("benchy");
        let lib = ModelLibrary::open(root.clone())?;

        let all = lib.list_models(None)?;
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].name, "3DBenchy.stl");
        assert_eq!(all[0].format, "stl");
        assert_eq!(all[0].size_bytes, STARTER_BENCHY_STL.len() as u64);

        let matched = lib.list_models(Some("benchy"))?;
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].name, "3DBenchy.stl");

        // Overwrite with custom user content and verify reopening never clobbers it.
        let benchy_path = root.join(STARTER_BENCHY_FILENAME);
        fs::write(&benchy_path, b"solid user_custom\nendsolid user_custom\n")?;
        let reopened = ModelLibrary::open(root.clone())?;
        let content = fs::read(reopened.root().join(STARTER_BENCHY_FILENAME))?;
        assert_eq!(content, b"solid user_custom\nendsolid user_custom\n");

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }

    #[test]
    fn enforces_extensions_depth_and_rejects_symlinks() -> Result<(), PrintError> {
        let root = temp_models_dir("filters");
        let lib = ModelLibrary::open(root.clone())?;

        // Valid 1-level subdir files
        let sub = root.join("parts");
        fs::create_dir(&sub)?;
        fs::write(sub.join("bracket.3mf"), b"PK\x03\x04")?;
        fs::write(sub.join("housing.STEP"), b"ISO-10303-21;")?;
        fs::write(sub.join("notes.txt"), b"ignore me")?;

        // 2-level nested file (must be ignored)
        let deep = sub.join("nested");
        fs::create_dir(&deep)?;
        fs::write(deep.join("too_deep.stl"), b"solid deep\nendsolid deep\n")?;

        // Symlinked file (must be rejected)
        let link_path = root.join("linked_benchy.stl");
        symlink(root.join(STARTER_BENCHY_FILENAME), &link_path)?;

        let all = lib.list_models(None)?;
        let names: Vec<&str> = all.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(
            names,
            vec!["3DBenchy.stl", "parts/bracket.3mf", "parts/housing.STEP"]
        );

        let step_hits = lib.list_models(Some("parts housing"))?;
        assert_eq!(step_hits.len(), 1);
        assert_eq!(step_hits[0].format, "step");

        let _ = fs::remove_dir_all(&root);
        Ok(())
    }
}
