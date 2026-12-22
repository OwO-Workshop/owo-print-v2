// SPDX-License-Identifier: Apache-2.0

//! `SlicerBackend` trait, type-enforced `ArgvBuilder`, headless `CliSlicerBackend`, and
//! build-time gated `MockSlicerBackend`.

use std::collections::VecDeque;
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read};
use std::num::NonZeroU32;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::slicer::discovery::{SlicerBinary, SlicerKind, has_control_or_nul};
use crate::slicer::error::{PlateError, SlicerError};
use crate::slicer::inspect::{InspectOptions, SlicedArchiveManifest, inspect_3mf_with_options};
use crate::slicer::pgroup::{GroupSlot, caught_signal, install_signal_forwarding, kill_group};
use crate::slicer::profiles::{check_presets, flatten_presets_for_bundle};

pub const DEFAULT_SLICE_TIMEOUT_SECS: u64 = 300;
pub const DEFAULT_PROBE_TIMEOUT_SECS: u64 = 15;
pub const MAX_STDIO_CAPTURE_BYTES: usize = 64 * 1024;
const SIGNAL_GRACE: Duration = Duration::from_secs(2);
const CHILD_WAIT_POLL_INTERVAL_MS: u64 = 20;
const MAX_STAGING_ATTEMPTS: u32 = 32;
const STDIO_READ_CHUNK_BYTES: usize = 8 * 1024;
const DEFAULT_EXPORT_FILENAME: &str = "sliced.gcode.3mf";
const SUBPROCESS_ENV_ALLOWLIST: [&str; 5] = ["HOME", "PATH", "TMPDIR", "LANG", "LC_ALL"];
const MODE_DIR_OWNER_ONLY: u32 = 0o700;
const MODE_FILE_OWNER_ONLY: u32 = 0o600;
const UNIX_GROUP_WORLD_WRITE_MASK: u32 = 0o022;
const MACOS_SIGABRT: i32 = 6;
const EXIT_CODE_SIGABRT: i32 = 134;

static STAGING_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum BedType {
    CoolPlate,
    EngineeringPlate,
    HighTempPlate,
    TexturedPeiPlate,
    SupertackPlate,
    Custom(String),
}

impl BedType {
    pub fn as_cli_value(&self) -> Result<&str, SlicerError> {
        match self {
            Self::CoolPlate => Ok("Cool Plate"),
            Self::EngineeringPlate => Ok("Engineering Plate"),
            Self::HighTempPlate => Ok("High Temp Plate"),
            Self::TexturedPeiPlate => Ok("Textured PEI Plate"),
            Self::SupertackPlate => Ok("Supertack Plate"),
            Self::Custom(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty()
                    || trimmed.starts_with('-')
                    || has_control_or_nul(OsStr::new(raw))
                {
                    return Err(SlicerError::InvalidArgument {
                        field: "curr_bed_type",
                        reason: "custom bed type must be non-empty without leading '-' or control characters"
                            .to_owned(),
                    });
                }
                Ok(raw.as_str())
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SlicePlateTarget {
    #[default]
    All,
    Plate(NonZeroU32),
}

impl SlicePlateTarget {
    fn as_cli_value(self) -> String {
        match self {
            Self::All => "0".to_owned(),
            Self::Plate(n) => n.get().to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BatchAction {
    Help,
    Version,
    Info,
    SliceAndExport {
        plate_target: SlicePlateTarget,
        export_filename: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlicerProbe {
    pub kind: SlicerKind,
    pub binary_path: PathBuf,
    pub version: String,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModelInfo {
    pub input_path: PathBuf,
    pub raw_output: String,
    pub bounding_box_mm: Option<[f64; 3]>,
    pub volume_cm3: Option<f64>,
    pub triangle_count: Option<u64>,
    pub manifold: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SliceRequest {
    pub input_models: Vec<PathBuf>,
    pub output_path: PathBuf,
    pub data_dir: Option<PathBuf>,
    pub settings_files: Vec<PathBuf>,
    pub filament_files: Vec<PathBuf>,
    pub filament_ids: Vec<String>,
    pub bed_type: Option<BedType>,
    pub orient: Option<bool>,
    pub arrange: Option<bool>,
    pub ensure_on_bed: bool,
    pub allow_newer_file: bool,
    pub plate_target: SlicePlateTarget,
    pub timeout: Option<Duration>,
    pub verify_md5: bool,
    pub staging_root: Option<PathBuf>,
}

impl SliceRequest {
    pub fn new(input_models: Vec<PathBuf>, output_path: PathBuf) -> Self {
        Self {
            input_models,
            output_path,
            data_dir: None,
            settings_files: Vec::new(),
            filament_files: Vec::new(),
            filament_ids: Vec::new(),
            bed_type: None,
            orient: None,
            arrange: None,
            ensure_on_bed: false,
            allow_newer_file: false,
            plate_target: SlicePlateTarget::All,
            timeout: None,
            verify_md5: true,
            staging_root: None,
        }
    }

    /// Creates a `SliceRequest` with a unique canonical `.gcode.3mf` output path inside `output_dir`.
    pub fn with_unique_output_in(
        input_models: Vec<PathBuf>,
        output_dir: &Path,
    ) -> Result<Self, SlicerError> {
        let stem = input_models
            .first()
            .and_then(|p| p.file_stem())
            .and_then(|s| s.to_str())
            .unwrap_or("sliced");
        let output_path = unique_slice_output_path(output_dir, stem)?;
        Ok(Self::new(input_models, output_path))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SliceOutput {
    pub output_path: PathBuf,
    pub manifest: SlicedArchiveManifest,
    pub duration_ms: u64,
    pub slicer_kind: SlicerKind,
}

#[derive(Debug, Clone)]
pub struct ArgvBuilder {
    action: BatchAction,
    slicer_kind: SlicerKind,
    data_dir: Option<PathBuf>,
    settings_files: Vec<PathBuf>,
    filament_files: Vec<PathBuf>,
    filament_ids: Vec<String>,
    bed_type: Option<BedType>,
    orient: Option<bool>,
    arrange: Option<bool>,
    ensure_on_bed: bool,
    allow_newer_file: bool,
    output_dir: Option<PathBuf>,
    input_models: Vec<PathBuf>,
}

impl ArgvBuilder {
    pub fn new(action: BatchAction) -> Self {
        Self {
            action,
            slicer_kind: SlicerKind::Auto,
            data_dir: None,
            settings_files: Vec::new(),
            filament_files: Vec::new(),
            filament_ids: Vec::new(),
            bed_type: None,
            orient: None,
            arrange: None,
            ensure_on_bed: false,
            allow_newer_file: false,
            output_dir: None,
            input_models: Vec::new(),
        }
    }

    pub fn from_slice_request(
        request: &SliceRequest,
        output_dir: PathBuf,
        export_filename: String,
    ) -> Self {
        Self::from_slice_request_for_kind(request, SlicerKind::Auto, output_dir, export_filename)
    }

    pub fn from_slice_request_for_kind(
        request: &SliceRequest,
        slicer_kind: SlicerKind,
        output_dir: PathBuf,
        export_filename: String,
    ) -> Self {
        Self {
            action: BatchAction::SliceAndExport {
                plate_target: request.plate_target,
                export_filename,
            },
            slicer_kind,
            data_dir: request.data_dir.clone(),
            settings_files: request.settings_files.clone(),
            filament_files: request.filament_files.clone(),
            filament_ids: request.filament_ids.clone(),
            bed_type: request.bed_type.clone(),
            orient: request.orient,
            arrange: request.arrange,
            ensure_on_bed: request.ensure_on_bed,
            allow_newer_file: request.allow_newer_file,
            output_dir: Some(output_dir),
            input_models: request.input_models.clone(),
        }
    }

    pub fn slicer_kind(mut self, kind: SlicerKind) -> Self {
        self.slicer_kind = kind;
        self
    }

    pub fn data_dir(mut self, dir: PathBuf) -> Self {
        self.data_dir = Some(dir);
        self
    }

    pub fn load_settings(mut self, files: Vec<PathBuf>) -> Self {
        self.settings_files = files;
        self
    }

    pub fn load_filaments(mut self, files: Vec<PathBuf>) -> Self {
        self.filament_files = files;
        self
    }

    pub fn load_filament_ids(mut self, ids: Vec<String>) -> Self {
        self.filament_ids = ids;
        self
    }

    pub fn curr_bed_type(mut self, bed_type: BedType) -> Self {
        self.bed_type = Some(bed_type);
        self
    }

    pub fn orient(mut self, enabled: bool) -> Self {
        self.orient = Some(enabled);
        self
    }

    pub fn arrange(mut self, enabled: bool) -> Self {
        self.arrange = Some(enabled);
        self
    }

    pub fn ensure_on_bed(mut self, enabled: bool) -> Self {
        self.ensure_on_bed = enabled;
        self
    }

    pub fn allow_newer_file(mut self, enabled: bool) -> Self {
        self.allow_newer_file = enabled;
        self
    }

    pub fn output_dir(mut self, dir: PathBuf) -> Self {
        self.output_dir = Some(dir);
        self
    }

    pub fn input_models(mut self, models: Vec<PathBuf>) -> Self {
        self.input_models = models;
        self
    }

    pub fn build(self) -> Result<Vec<OsString>, SlicerError> {
        let mut argv: Vec<OsString> = Vec::new();

        if let Some(ref data_dir) = self.data_dir {
            validate_option_path(data_dir, "data_dir")?;
            argv.push(OsString::from("--datadir"));
            argv.push(data_dir.as_os_str().to_os_string());
        }

        if !self.settings_files.is_empty() {
            let joined = join_semicolon_paths(&self.settings_files, "load_settings")?;
            argv.push(OsString::from("--load-settings"));
            argv.push(joined);
        }

        if !self.filament_files.is_empty() {
            let joined = join_semicolon_paths(&self.filament_files, "load_filaments")?;
            argv.push(OsString::from("--load-filaments"));
            argv.push(joined);
        }

        if !self.filament_ids.is_empty() {
            let joined = join_filament_ids(&self.filament_ids)?;
            argv.push(OsString::from("--load-filament-ids"));
            argv.push(OsString::from(joined));
        }

        if let Some(ref bed) = self.bed_type {
            let cli_val = bed.as_cli_value()?;
            // BambuStudio CLI does not accept `--curr-bed-type`.
            if self.slicer_kind != SlicerKind::BambuStudio {
                argv.push(OsString::from("--curr-bed-type"));
                argv.push(OsString::from(cli_val));
            }
        }

        if let Some(orient) = self.orient {
            argv.push(OsString::from("--orient"));
            argv.push(OsString::from(if orient { "1" } else { "0" }));
        }

        if let Some(arrange) = self.arrange {
            argv.push(OsString::from("--arrange"));
            argv.push(OsString::from(if arrange { "1" } else { "0" }));
        }

        if self.ensure_on_bed {
            argv.push(OsString::from("--ensure-on-bed"));
        }

        if self.allow_newer_file {
            argv.push(OsString::from("--allow-newer-file"));
        }

        match self.action {
            BatchAction::Help => {
                argv.push(OsString::from("--help"));
            }
            BatchAction::Version => {
                argv.push(OsString::from("--version"));
            }
            BatchAction::Info => {
                if self.input_models.is_empty() {
                    return Err(SlicerError::InvalidArgument {
                        field: "input_models",
                        reason: "--info requires at least one input model path".to_owned(),
                    });
                }
                argv.push(OsString::from("--info"));
            }
            BatchAction::SliceAndExport {
                plate_target,
                export_filename,
            } => {
                validate_export_filename(&export_filename)?;
                let output_dir =
                    self.output_dir
                        .as_ref()
                        .ok_or_else(|| SlicerError::InvalidArgument {
                            field: "output_dir",
                            reason: "slice action requires --outputdir staging directory"
                                .to_owned(),
                        })?;
                validate_option_path(output_dir, "output_dir")?;
                if self.input_models.is_empty() {
                    return Err(SlicerError::InvalidArgument {
                        field: "input_models",
                        reason: "slice action requires at least one input model".to_owned(),
                    });
                }
                argv.push(OsString::from("--slice"));
                argv.push(OsString::from(plate_target.as_cli_value()));
                argv.push(OsString::from("--outputdir"));
                argv.push(output_dir.as_os_str().to_os_string());
                argv.push(OsString::from("--export-3mf"));
                argv.push(OsString::from(export_filename));
            }
        }

        if !self.input_models.is_empty() {
            argv.push(OsString::from("--"));
            for model in &self.input_models {
                validate_safe_arg_path(model, "input_models")?;
                argv.push(model.as_os_str().to_os_string());
            }
        }

        Ok(argv)
    }
}

pub trait SlicerBackend: Send + Sync {
    fn probe(&self) -> Result<SlicerProbe, SlicerError>;
    fn inspect_model(&self, model_path: &Path) -> Result<ModelInfo, SlicerError>;
    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError>;
    fn staging_root(&self) -> Option<&Path> {
        None
    }
}

#[derive(Debug, Clone)]
pub struct CliSlicerBackend {
    binary: SlicerBinary,
    probe_timeout: Duration,
    default_timeout: Duration,
    staging_root: Option<PathBuf>,
}

impl CliSlicerBackend {
    pub fn new(binary: SlicerBinary) -> Self {
        Self {
            binary,
            probe_timeout: Duration::from_secs(DEFAULT_PROBE_TIMEOUT_SECS),
            default_timeout: Duration::from_secs(DEFAULT_SLICE_TIMEOUT_SECS),
            staging_root: None,
        }
    }

    pub fn discover(kind: SlicerKind, explicit_path: Option<&Path>) -> Result<Self, SlicerError> {
        let binary = crate::slicer::discovery::discover_slicer(kind, explicit_path)?;
        Ok(Self::new(binary))
    }

    pub fn with_probe_timeout(mut self, timeout: Duration) -> Self {
        self.probe_timeout = timeout;
        self
    }

    pub fn with_default_timeout(mut self, timeout: Duration) -> Self {
        self.default_timeout = timeout;
        self
    }

    #[must_use]
    pub fn default_timeout(&self) -> Duration {
        self.default_timeout
    }

    pub fn with_staging_root(mut self, staging_root: PathBuf) -> Self {
        self.staging_root = Some(staging_root);
        self
    }

    pub fn binary(&self) -> &SlicerBinary {
        &self.binary
    }

    fn run_command(
        &self,
        argv: &[OsString],
        timeout: Duration,
        tmpdir_override: Option<&Path>,
    ) -> Result<CommandCapture, SlicerError> {
        let mut env: Vec<(&str, OsString)> = SUBPROCESS_ENV_ALLOWLIST
            .iter()
            .filter_map(|key| std::env::var_os(key).map(|val| (*key, val)))
            .collect();
        if let Some(tmp) = tmpdir_override {
            env.push(("TMPDIR", tmp.as_os_str().to_owned()));
        }
        run_bounded(&self.binary.path, argv, &env, tmpdir_override, timeout).map_err(|err| match err {
            SlicerError::ProcessFailed {
                exit_code,
                signal,
                stderr_tail,
            } if is_aqua_session_abort(exit_code, signal, &stderr_tail) => {
                SlicerError::AquaSessionUnavailable {
                    exit_code,
                    signal,
                    stderr_tail,
                    hint: "Run inside an active macOS Aqua GUI login session (not a headless SSH/launchd context without WindowServer access).".to_owned(),
                }
            }
            other => other,
        })
    }
}

pub(crate) fn run_bounded(
    program: &Path,
    argv: &[OsString],
    env: &[(&str, OsString)],
    cwd: Option<&Path>,
    timeout: Duration,
) -> Result<CommandCapture, SlicerError> {
    let mut deadline =
        Instant::now()
            .checked_add(timeout)
            .ok_or_else(|| SlicerError::InvalidArgument {
                field: "timeout",
                reason: "timeout duration overflows monotonic clock".to_owned(),
            })?;

    let mut cmd = Command::new(program);
    cmd.args(argv);
    cmd.env_clear();
    cmd.envs(env.iter().map(|(key, val)| (key, val)));
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }

    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);

    install_signal_forwarding()?;
    let slot = GroupSlot::reserve()?;
    let mut child_guard = ChildGuard::new(cmd.spawn()?);
    let pgid = libc::pid_t::try_from(child_guard.child_mut().id())
        .map_err(|_| io::Error::other("child pid out of range"))?;
    slot.set(pgid);
    let stdout_pipe = child_guard
        .child_mut()
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("failed to capture child stdout pipe"))?;
    let stderr_pipe = child_guard
        .child_mut()
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("failed to capture child stderr pipe"))?;

    let stdout_buf = Arc::new(Mutex::new(VecDeque::new()));
    let stderr_buf = Arc::new(Mutex::new(VecDeque::new()));
    let stdout_buf_t = Arc::clone(&stdout_buf);
    let stderr_buf_t = Arc::clone(&stderr_buf);

    let stdout_handle = thread::spawn(move || {
        read_tail_and_drain(stdout_pipe, stdout_buf_t, MAX_STDIO_CAPTURE_BYTES);
    });
    let stderr_handle = thread::spawn(move || {
        read_tail_and_drain(stderr_pipe, stderr_buf_t, MAX_STDIO_CAPTURE_BYTES);
    });

    let poll_sleep = Duration::from_millis(CHILD_WAIT_POLL_INTERVAL_MS);
    let timed_out = || SlicerError::Timeout {
        timeout_secs: timeout.as_secs().max(1),
        stderr_tail: String::from_utf8_lossy(&snapshot_tail(&stderr_buf)).into_owned(),
    };

    let status = loop {
        match child_guard.child_mut().try_wait()? {
            Some(exit_status) => {
                child_guard.disarm();
                if caught_signal() {
                    kill_group(pgid);
                }
                break exit_status;
            }
            None => {
                if caught_signal() {
                    deadline = Instant::now()
                        .checked_add(SIGNAL_GRACE)
                        .map_or(deadline, |grace| deadline.min(grace));
                }
                if Instant::now() >= deadline {
                    child_guard.kill_and_reap();
                    return Err(timed_out());
                }
                thread::sleep(poll_sleep);
            }
        }
    };

    while !(stdout_handle.is_finished() && stderr_handle.is_finished()) {
        if Instant::now() >= deadline {
            kill_group(pgid);
            return Err(timed_out());
        }
        thread::sleep(poll_sleep);
    }
    let _ = stdout_handle.join();
    let _ = stderr_handle.join();
    let stdout_bytes = snapshot_tail(&stdout_buf);
    let stderr_bytes = snapshot_tail(&stderr_buf);

    let stdout = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr = String::from_utf8_lossy(&stderr_bytes).into_owned();

    if !status.success() {
        return Err(SlicerError::ProcessFailed {
            exit_code: status.code(),
            signal: status.signal(),
            stderr_tail: stderr,
        });
    }

    Ok(CommandCapture { stdout, stderr })
}

impl SlicerBackend for CliSlicerBackend {
    fn staging_root(&self) -> Option<&Path> {
        self.staging_root.as_deref()
    }

    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        // Run inside an isolated staging cwd so BambuStudio cannot drop `result.json` into cwd.
        let staging_dir = StagingDir::create(self.staging_root.as_deref())?;
        let version_argv = ArgvBuilder::new(BatchAction::Version).build()?;
        let capture = match self.run_command(
            &version_argv,
            self.probe_timeout,
            Some(staging_dir.path()),
        ) {
            Ok(out) => out,
            Err(SlicerError::ProcessFailed { .. }) => {
                let help_argv = ArgvBuilder::new(BatchAction::Help).build()?;
                self.run_command(&help_argv, self.probe_timeout, Some(staging_dir.path()))?
            }
            Err(other) => return Err(other),
        };

        let combined = if !capture.stdout.trim().is_empty() {
            capture.stdout
        } else {
            capture.stderr
        };

        let version = combined
            .lines()
            .map(str::trim)
            .find(|line| !line.is_empty())
            .unwrap_or("unknown")
            .to_owned();

        let detected_kind = match self.binary.kind {
            SlicerKind::Auto => {
                let lower = combined.to_ascii_lowercase();
                if lower.contains("orca") {
                    SlicerKind::OrcaSlicer
                } else if lower.contains("bambu") {
                    SlicerKind::BambuStudio
                } else {
                    SlicerKind::Auto
                }
            }
            explicit => explicit,
        };

        Ok(SlicerProbe {
            kind: detected_kind,
            binary_path: self.binary.path.clone(),
            version,
        })
    }

    fn inspect_model(&self, model_path: &Path) -> Result<ModelInfo, SlicerError> {
        validate_existing_regular_file(model_path, "model_path")?;
        let staging_dir = StagingDir::create(self.staging_root.as_deref())?;
        let argv = ArgvBuilder::new(BatchAction::Info)
            .input_models(vec![model_path.to_path_buf()])
            .build()?;
        let capture = self.run_command(&argv, self.probe_timeout, Some(staging_dir.path()))?;
        let raw_output = if !capture.stdout.trim().is_empty() {
            capture.stdout
        } else {
            capture.stderr
        };
        Ok(parse_model_info(model_path.to_path_buf(), raw_output))
    }

    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        let started = Instant::now();

        if request.input_models.is_empty() {
            return Err(SlicerError::InvalidArgument {
                field: "input_models",
                reason: "at least one input model is required".to_owned(),
            });
        }
        for model in &request.input_models {
            validate_existing_regular_file(model, "input_models")?;
        }
        for settings in &request.settings_files {
            validate_existing_regular_file(settings, "settings_files")?;
        }
        for filament in &request.filament_files {
            validate_existing_regular_file(filament, "filament_files")?;
        }
        if let Some(ref data_dir) = request.data_dir {
            validate_existing_non_symlink_dir(data_dir, "data_dir", false)?;
        }
        let canonical_output = validate_output_destination(&request.output_path)?;

        let staging_base = request
            .staging_root
            .as_deref()
            .or(self.staging_root.as_deref());
        let staging_dir = StagingDir::create(staging_base)?;
        let checked_presets = check_presets(
            &request.settings_files,
            &request.filament_files,
            Some(staging_dir.path()),
        )
        .map_err(|err| match err {
            PlateError::Slicer(slicer_err) => slicer_err,
            other => SlicerError::InvalidArgument {
                field: "presets",
                reason: other.to_string(),
            },
        })?;
        let (settings_files, filament_files) = flatten_presets_for_bundle(
            &self.binary.path,
            &checked_presets.settings_files,
            &checked_presets.filament_files,
            staging_dir.path(),
        )?;
        let mut effective_request = request.clone();
        effective_request.settings_files = settings_files;
        effective_request.filament_files = filament_files;

        let export_filename = DEFAULT_EXPORT_FILENAME.to_owned();
        let argv = ArgvBuilder::from_slice_request_for_kind(
            &effective_request,
            self.binary.kind,
            staging_dir.path().to_path_buf(),
            export_filename.clone(),
        )
        .build()?;

        let timeout = request.timeout.unwrap_or(self.default_timeout);
        let _capture = self.run_command(&argv, timeout, Some(staging_dir.path()))?;

        let staged_output = staging_dir.path().join(&export_filename);
        let staged_meta = fs::symlink_metadata(&staged_output).map_err(|err| {
            if err.kind() == io::ErrorKind::NotFound {
                SlicerError::OutputMissing {
                    expected: staged_output.clone(),
                }
            } else {
                SlicerError::Io(err)
            }
        })?;
        if staged_meta.file_type().is_symlink() || !staged_meta.is_file() {
            return Err(SlicerError::InvalidPath {
                path: staged_output,
                reason: "staged slicer output must be a regular non-symlink file".to_owned(),
            });
        }

        let manifest = inspect_3mf_with_options(
            &staged_output,
            &InspectOptions {
                verify_md5: request.verify_md5,
                require_sliced: true,
                ..InspectOptions::default()
            },
        )?;

        move_staged_output_atomically(&staged_output, &canonical_output)?;

        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        Ok(SliceOutput {
            output_path: canonical_output,
            manifest,
            duration_ms,
            slicer_kind: self.binary.kind,
        })
    }
}

struct ChildGuard {
    child: Child,
    reaped: bool,
}

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self {
            child,
            reaped: false,
        }
    }

    fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    fn disarm(&mut self) {
        self.reaped = true;
    }

    fn kill_and_reap(&mut self) {
        if !self.reaped {
            match libc::pid_t::try_from(self.child.id()) {
                Ok(pgid) => kill_group(pgid),
                Err(_) => {
                    let _ = self.child.kill();
                }
            }
            let _ = self.child.wait();
            self.reaped = true;
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

pub(crate) struct CommandCapture {
    stdout: String,
    stderr: String,
}

fn read_tail_and_drain<R: Read>(mut reader: R, dest: Arc<Mutex<VecDeque<u8>>>, max_bytes: usize) {
    let mut buf = [0u8; STDIO_READ_CHUNK_BYTES];
    loop {
        match reader.read(&mut buf) {
            Ok(0) => break,
            Err(ref err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
            Ok(n) => {
                if max_bytes == 0 {
                    continue;
                }
                let slice = &buf[..n];
                let mut guard = dest.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                if slice.len() >= max_bytes {
                    guard.clear();
                    guard.extend(&slice[slice.len() - max_bytes..]);
                } else {
                    let overflow = guard
                        .len()
                        .saturating_add(slice.len())
                        .saturating_sub(max_bytes);
                    if overflow > 0 {
                        guard.drain(..overflow);
                    }
                    guard.extend(slice);
                }
            }
        }
    }
}

fn snapshot_tail(buf: &Arc<Mutex<VecDeque<u8>>>) -> Vec<u8> {
    let guard = buf.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    guard.iter().copied().collect()
}

fn is_aqua_session_abort(exit_code: Option<i32>, signal: Option<i32>, stderr: &str) -> bool {
    let lower = stderr.to_ascii_lowercase();
    let aqua_signatures = [
        "windowserver",
        "cgs_require_init",
        "kcgerrorfailure",
        "nsinternalinconsistencyexception",
        "_registerapplication",
        "aqua session",
        "lsopenurlswithrole",
        "failed to initialize gui",
        "cgconnection",
    ];
    if aqua_signatures.iter().any(|sig| lower.contains(sig)) {
        return true;
    }

    let aborted = signal == Some(MACOS_SIGABRT) || exit_code == Some(EXIT_CODE_SIGABRT);
    aborted
        && (lower.contains("cocoa")
            || lower.contains("nswindow")
            || lower.contains("quartz")
            || lower.contains("wxapp")
            || lower.contains("display"))
}

fn validate_safe_arg_path(path: &Path, field: &'static str) -> Result<(), SlicerError> {
    if path.as_os_str().is_empty() {
        return Err(SlicerError::InvalidArgument {
            field,
            reason: "path must not be empty".to_owned(),
        });
    }
    if has_control_or_nul(path.as_os_str()) {
        return Err(SlicerError::InvalidArgument {
            field,
            reason: "path contains NUL or control characters".to_owned(),
        });
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(SlicerError::InvalidArgument {
            field,
            reason: "path must not contain '..' traversal".to_owned(),
        });
    }
    Ok(())
}

fn validate_option_path(path: &Path, field: &'static str) -> Result<(), SlicerError> {
    validate_safe_arg_path(path, field)?;
    if path.as_os_str().as_encoded_bytes().starts_with(b"-") {
        return Err(SlicerError::InvalidArgument {
            field,
            reason: "option path must not start with '-'".to_owned(),
        });
    }
    Ok(())
}

fn join_semicolon_paths(paths: &[PathBuf], field: &'static str) -> Result<OsString, SlicerError> {
    let mut joined = OsString::new();
    for (idx, path) in paths.iter().enumerate() {
        validate_option_path(path, field)?;
        if path.as_os_str().as_encoded_bytes().contains(&b';') {
            return Err(SlicerError::InvalidArgument {
                field,
                reason: "semicolon-delimited profile path must not contain ';'".to_owned(),
            });
        }
        if idx > 0 {
            joined.push(";");
        }
        joined.push(path.as_os_str());
    }
    Ok(joined)
}

fn join_filament_ids(ids: &[String]) -> Result<String, SlicerError> {
    let mut out = String::new();
    for (idx, id) in ids.iter().enumerate() {
        if id.trim().is_empty()
            || id.starts_with('-')
            || id.contains(',')
            || id.contains(';')
            || has_control_or_nul(OsStr::new(id))
        {
            return Err(SlicerError::InvalidArgument {
                field: "load_filament_ids",
                reason: format!("invalid filament ID '{id}'"),
            });
        }
        if idx > 0 {
            out.push(',');
        }
        out.push_str(id);
    }
    Ok(out)
}

fn validate_export_filename(name: &str) -> Result<(), SlicerError> {
    if name.is_empty()
        || name.starts_with('-')
        || name.contains('/')
        || name.contains('\\')
        || has_control_or_nul(OsStr::new(name))
    {
        return Err(SlicerError::InvalidArgument {
            field: "export_filename",
            reason: format!("export filename must be a plain filename, got '{name}'"),
        });
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(SlicerError::InvalidArgument {
            field: "export_filename",
            reason: format!("export filename must be a single path component, got '{name}'"),
        }),
    }
}

pub(crate) fn validate_existing_regular_file(
    path: &Path,
    field: &'static str,
) -> Result<(), SlicerError> {
    validate_safe_arg_path(path, field)?;
    let meta = fs::symlink_metadata(path).map_err(|err| SlicerError::InvalidPath {
        path: path.to_path_buf(),
        reason: format!("unable to stat {field}: {err}"),
    })?;
    if meta.file_type().is_symlink() {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: format!("{field} must not be a symlink"),
        });
    }
    if !meta.is_file() {
        return Err(SlicerError::InvalidPath {
            path: path.to_path_buf(),
            reason: format!("{field} must be a regular file"),
        });
    }
    Ok(())
}

pub(crate) fn validate_existing_non_symlink_dir(
    dir: &Path,
    field: &'static str,
    require_private_perms: bool,
) -> Result<(), SlicerError> {
    validate_option_path(dir, field)?;
    let meta = fs::symlink_metadata(dir).map_err(|err| SlicerError::InvalidPath {
        path: dir.to_path_buf(),
        reason: format!("{field} unavailable: {err}"),
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(SlicerError::InvalidPath {
            path: dir.to_path_buf(),
            reason: format!("{field} must be a non-symlink directory"),
        });
    }
    if require_private_perms && (meta.permissions().mode() & UNIX_GROUP_WORLD_WRITE_MASK != 0) {
        return Err(SlicerError::InvalidPath {
            path: dir.to_path_buf(),
            reason: format!("{field} must not be group- or world-writable"),
        });
    }
    Ok(())
}

fn normalized_parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// Canonicalizes the parent directory of an output file path (handling macOS `/tmp` ->
/// `/private/tmp` and `/var` -> `/private/var` symlinks) and validates the destination does not
/// already exist.
pub fn canonicalize_output_path(path: &Path) -> Result<PathBuf, SlicerError> {
    validate_output_destination(path)
}

/// Generates a unique, canonical `<stem>-<pid>-<nanos>-<seq>.gcode.3mf` output path inside `dir`
/// so consecutive slices never collide with `output_path already exists`.
pub fn unique_slice_output_path(dir: &Path, stem: &str) -> Result<PathBuf, SlicerError> {
    validate_option_path(dir, "output_dir")?;
    let canonical_dir = fs::canonicalize(dir).map_err(|err| SlicerError::InvalidPath {
        path: dir.to_path_buf(),
        reason: format!("output directory unavailable: {err}"),
    })?;
    let dir_meta = fs::metadata(&canonical_dir).map_err(|err| SlicerError::InvalidPath {
        path: canonical_dir.clone(),
        reason: format!("unable to stat output directory: {err}"),
    })?;
    if !dir_meta.is_dir() {
        return Err(SlicerError::InvalidPath {
            path: canonical_dir,
            reason: "output_dir must be a directory".to_owned(),
        });
    }

    let cleaned: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect();
    let trimmed = cleaned.trim_matches(|c| c == '-' || c == '_');
    let safe_stem = if trimmed.is_empty() {
        "sliced"
    } else {
        trimmed
    };

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);

    for _ in 0..MAX_STAGING_ATTEMPTS {
        let seq = STAGING_SEQ.fetch_add(1, Ordering::SeqCst);
        let candidate = canonical_dir.join(format!("{safe_stem}-{pid}-{nanos}-{seq}.gcode.3mf"));
        match fs::symlink_metadata(&candidate) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(candidate),
            Ok(_) => continue,
            Err(err) => return Err(SlicerError::Io(err)),
        }
    }

    Err(SlicerError::Io(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "exhausted attempts to generate unique slice output filename",
    )))
}

fn validate_output_destination(path: &Path) -> Result<PathBuf, SlicerError> {
    validate_safe_arg_path(path, "output_path")?;
    let file_name = path.file_name().ok_or_else(|| SlicerError::InvalidPath {
        path: path.to_path_buf(),
        reason: "output_path must include a filename".to_owned(),
    })?;

    let parent = normalized_parent(path);
    let canonical_parent = fs::canonicalize(parent).map_err(|err| SlicerError::InvalidPath {
        path: parent.to_path_buf(),
        reason: format!("output parent directory unavailable: {err}"),
    })?;
    let parent_meta = fs::metadata(&canonical_parent).map_err(|err| SlicerError::InvalidPath {
        path: canonical_parent.clone(),
        reason: format!("unable to stat output parent directory: {err}"),
    })?;
    if !parent_meta.is_dir() {
        return Err(SlicerError::InvalidPath {
            path: canonical_parent,
            reason: "output parent directory must be a directory".to_owned(),
        });
    }

    let canonical_output = canonical_parent.join(file_name);
    match fs::symlink_metadata(&canonical_output) {
        Ok(_) => {
            return Err(SlicerError::InvalidPath {
                path: canonical_output,
                reason: "output_path already exists; slices never overwrite".to_owned(),
            });
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => {
            return Err(SlicerError::InvalidPath {
                path: canonical_output,
                reason: format!("unable to inspect output_path: {err}"),
            });
        }
    }
    Ok(canonical_output)
}

pub(crate) struct StagingDir {
    path: PathBuf,
}

impl StagingDir {
    pub(crate) fn create(explicit_root: Option<&Path>) -> Result<Self, SlicerError> {
        let base = if let Some(root) = explicit_root {
            validate_existing_non_symlink_dir(root, "staging_root", true)?;
            root.to_path_buf()
        } else {
            let candidate = std::env::var_os("DARWIN_USER_TEMP_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(std::env::temp_dir);
            validate_option_path(&candidate, "staging_root")?;
            fs::canonicalize(&candidate).map_err(|err| SlicerError::InvalidPath {
                path: candidate,
                reason: format!("unable to resolve platform temp directory: {err}"),
            })?
        };

        let pid = std::process::id();
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);

        for _ in 0..MAX_STAGING_ATTEMPTS {
            let seq = STAGING_SEQ.fetch_add(1, Ordering::SeqCst);
            let candidate = base.join(format!("owo-print-stage-{pid}-{nanos}-{seq}"));
            match DirBuilder::new()
                .mode(MODE_DIR_OWNER_ONLY)
                .create(&candidate)
            {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(SlicerError::Io(err)),
            }
        }

        Err(SlicerError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exhausted attempts to create unique 0700 staging directory",
        )))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct TempFileGuard {
    path: PathBuf,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn move_staged_output_atomically(staged: &Path, destination: &Path) -> Result<(), SlicerError> {
    fs::set_permissions(staged, Permissions::from_mode(MODE_FILE_OWNER_ONLY))?;
    File::open(staged)?.sync_all()?;

    match fs::hard_link(staged, destination) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::CrossesDevices => {
            let parent = normalized_parent(destination);
            let pid = std::process::id();

            for _ in 0..MAX_STAGING_ATTEMPTS {
                let seq = STAGING_SEQ.fetch_add(1, Ordering::SeqCst);
                let sibling_tmp = parent.join(format!(".owo-print-atomic-{pid}-{seq}.tmp"));
                let mut dst_file = match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(MODE_FILE_OWNER_ONLY)
                    .open(&sibling_tmp)
                {
                    Ok(f) => f,
                    Err(open_err) if open_err.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(open_err) => return Err(SlicerError::Io(open_err)),
                };
                let _guard = TempFileGuard {
                    path: sibling_tmp.clone(),
                };

                let mut src_file = File::open(staged)?;
                io::copy(&mut src_file, &mut dst_file)?;
                dst_file.sync_all()?;
                drop(dst_file);

                fs::hard_link(&sibling_tmp, destination)?;
                return Ok(());
            }

            Err(SlicerError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "exhausted attempts to create unique atomic sibling output file",
            )))
        }
        Err(err) => Err(SlicerError::Io(err)),
    }
}

fn parse_model_info(input_path: PathBuf, raw_output: String) -> ModelInfo {
    let mut size_x: Option<f64> = None;
    let mut size_y: Option<f64> = None;
    let mut size_z: Option<f64> = None;
    let mut volume_cm3: Option<f64> = None;
    let mut triangle_count: Option<u64> = None;
    let mut manifold: Option<bool> = None;

    for raw_line in raw_output.lines() {
        let line = raw_line.trim();
        let Some((lhs, rhs)) = line.split_once('=').or_else(|| line.split_once(':')) else {
            continue;
        };
        let key = lhs.trim().to_ascii_lowercase();
        let val = rhs.trim();

        match key.as_str() {
            "size_x" => size_x = val.parse::<f64>().ok().filter(|v| v.is_finite()),
            "size_y" => size_y = val.parse::<f64>().ok().filter(|v| v.is_finite()),
            "size_z" => size_z = val.parse::<f64>().ok().filter(|v| v.is_finite()),
            "volume" => volume_cm3 = val.parse::<f64>().ok().filter(|v| v.is_finite()),
            "number_of_facets" | "facets" | "triangles" => {
                triangle_count = val.parse::<u64>().ok();
            }
            "manifold" => {
                manifold = match val.to_ascii_lowercase().as_str() {
                    "yes" | "true" | "1" => Some(true),
                    "no" | "false" | "0" => Some(false),
                    _ => None,
                };
            }
            _ => {}
        }
    }

    let bounding_box_mm = match (size_x, size_y, size_z) {
        (Some(x), Some(y), Some(z)) => Some([x, y, z]),
        _ => None,
    };

    ModelInfo {
        input_path,
        raw_output,
        bounding_box_mm,
        volume_cm3,
        triangle_count,
        manifold,
    }
}

#[cfg(any(test, feature = "sim"))]
#[derive(Debug)]
pub struct MockSlicerBackend {
    probe: SlicerProbe,
    model_info: ModelInfo,
    manifest: SlicedArchiveManifest,
    recorded_requests: Mutex<Vec<SliceRequest>>,
}

#[cfg(any(test, feature = "sim"))]
impl MockSlicerBackend {
    pub fn new(probe: SlicerProbe, model_info: ModelInfo, manifest: SlicedArchiveManifest) -> Self {
        Self {
            probe,
            model_info,
            manifest,
            recorded_requests: Mutex::new(Vec::new()),
        }
    }

    pub fn recorded_requests(&self) -> Result<Vec<SliceRequest>, SlicerError> {
        let guard = self
            .recorded_requests
            .lock()
            .map_err(|_| SlicerError::ProcessFailed {
                exit_code: None,
                signal: None,
                stderr_tail: "mock request log poisoned".to_owned(),
            })?;
        Ok(guard.clone())
    }
}

#[cfg(any(test, feature = "sim"))]
impl SlicerBackend for MockSlicerBackend {
    fn probe(&self) -> Result<SlicerProbe, SlicerError> {
        Ok(self.probe.clone())
    }

    fn inspect_model(&self, model_path: &Path) -> Result<ModelInfo, SlicerError> {
        let mut info = self.model_info.clone();
        info.input_path = model_path.to_path_buf();
        Ok(info)
    }

    fn slice(&self, request: &SliceRequest) -> Result<SliceOutput, SlicerError> {
        let mut guard = self
            .recorded_requests
            .lock()
            .map_err(|_| SlicerError::ProcessFailed {
                exit_code: None,
                signal: None,
                stderr_tail: "mock request log poisoned".to_owned(),
            })?;
        guard.push(request.clone());

        Ok(SliceOutput {
            output_path: request.output_path.clone(),
            manifest: self.manifest.clone(),
            duration_ms: 1,
            slicer_kind: self.probe.kind,
        })
    }
}
