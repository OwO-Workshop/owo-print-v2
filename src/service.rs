// SPDX-License-Identifier: Apache-2.0

//! Lean 13-tool `AbilityManifest`, compact `PrintViewState` (`<= 4_096` B JSON) builder,
//! and `PrintService` action dispatcher for `owo-printd`.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Seek, SeekFrom};
use std::num::NonZeroU64;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::bambu::mqtt::schema::format_hms_code;
use crate::core::backend::PrinterBackend;
use crate::core::domain::{
    AmsMapping, AmsSlotRef, LightMode, PrinterCommand, PrinterModel, PrinterTelemetry,
    ProjectFileRequest, SpeedProfile, UploadTarget,
};
use crate::core::safety::TempCaps;
use crate::models::ModelLibrary;
use crate::shm_camera::ShmCameraWriter;
use crate::slicer::backend::StagingDir;
use crate::slicer::{
    InspectLimits, InspectOptions, LoadedTray, PartFilament, ProjectSettingsSummary,
    SLICE_GCODE_FORBIDDEN_COMMANDS, SliceRequest, SlicedArchiveManifest, SlicedPlateManifest,
    SlicerBackend, SlotMapError, SlotMappingPlan, TraySource, build_objects,
    canonicalize_output_path, inspect_3mf_reader, inspect_plate_gcode_safety_reader, loaded_trays,
    match_tray_by_color, model_settings_config, plan_filament_slots, plate_filaments,
    seed_default_h2c_presets, seed_h2c_presets, stage_with_model_settings,
    topology_from_telemetry, unique_slice_output_path,
};

/// Canonical `owod` service identifier.
pub const PRINT_SERVICE_ID: &str = "print";

/// Canonical `owod` `StateTable` key for live printer status.
pub const PRINT_STATUS_STATE_KEY: &str = "print.status";

/// Maximum serialized JSON byte size for `print.status` (`4 KiB`, matching `owo-ctl` / `owo-mux`).
pub const PRINT_STATE_MAX_BYTES: usize = owo_ctl::MAX_STATE_PAYLOAD_BYTES;

/// Maximum HMS alert entries serialized into `print.status` / `get_status` payloads
/// so alerts plus up to 16 AMS slots fit comfortably within `PRINT_STATE_MAX_BYTES` (`4_096` B).
const MAX_STATUS_HMS_ALERTS: usize = 8;

/// Maximum characters preserved per HMS alert message in status payloads
/// (8 alerts * ~128 ASCII chars stays well below `PRINT_STATE_MAX_BYTES`).
const MAX_STATUS_HMS_MESSAGE_CHARS: usize = 128;

/// Canonical list of all 13 lean OwO Print v2 ability command names.
pub const PRINT_TOOL_NAMES: [&str; 13] = [
    "print.list_printers",
    "print.get_status",
    "print.get_camera_frame",
    "print.list_models",
    "print.list_profiles",
    "print.slice",
    "print.start_job",
    "print.pause_job",
    "print.resume_job",
    "print.cancel_job",
    "print.set_temperatures",
    "print.set_speed",
    "print.control_aux",
];

/// Wire-compatible `CommandSpec` for `owod` `service.register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandSpec {
    pub name: String,
    pub description: String,
    pub input_schema: Map<String, Value>,
    pub output_schema: Map<String, Value>,
    pub risk_tier: String,
    pub requires_approval: bool,
}

/// Wire-compatible `EventSpec` for `owod` `service.register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSpec {
    pub topic: String,
    pub description: String,
}

/// Wire-compatible `SurfaceSpec` for `owod` `service.register`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SurfaceSpec {
    pub surface: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub route_params: Vec<String>,
}

/// Wire-compatible `AbilityManifest` registered with `owod`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AbilityManifest {
    pub commands: Vec<CommandSpec>,
    pub events: Vec<EventSpec>,
    pub surfaces: Vec<SurfaceSpec>,
}

fn empty_object_schema() -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("type".to_owned(), Value::String("object".to_owned()));
    map.insert("properties".to_owned(), Value::Object(Map::new()));
    map
}

fn object_schema(properties: Value, required: &[&str]) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("type".to_owned(), Value::String("object".to_owned()));
    map.insert("properties".to_owned(), properties);
    if !required.is_empty() {
        map.insert(
            "required".to_owned(),
            Value::Array(
                required
                    .iter()
                    .map(|s| Value::String((*s).to_owned()))
                    .collect(),
            ),
        );
    }
    map
}

fn cmd(
    name: &str,
    description: &str,
    input_schema: Map<String, Value>,
    risk_tier: &str,
    requires_approval: bool,
) -> CommandSpec {
    CommandSpec {
        name: name.to_owned(),
        description: description.to_owned(),
        input_schema,
        output_schema: empty_object_schema(),
        risk_tier: risk_tier.to_owned(),
        requires_approval,
    }
}

/// Builds the lean 13-tool `AbilityManifest` for `owo-printd`.
#[must_use]
pub fn print_ability_manifest() -> AbilityManifest {
    let commands = vec![
        cmd(
            "print.list_printers",
            "List configured LAN 3D printers and their connection status.",
            empty_object_schema(),
            "read_only",
            false,
        ),
        cmd(
            "print.get_status",
            "Get live printer telemetry, temperatures, active job, and loaded AMS trays.",
            object_schema(
                json!({ "printer_id": { "type": "string" } }),
                &[],
            ),
            "read_only",
            false,
        ),
        cmd(
            "print.get_camera_frame",
            "Get metadata for the latest local printer bed camera frame.",
            object_schema(
                json!({ "printer_id": { "type": "string" } }),
                &[],
            ),
            "read_only",
            false,
        ),
        cmd(
            "print.list_models",
            "List local 3D models (.stl, .3mf, .step) with optional case-insensitive token query.",
            object_schema(
                json!({ "query": { "type": "string" } }),
                &[],
            ),
            "read_only",
            false,
        ),
        cmd(
            "print.list_profiles",
            "List available local slicer machine, process, and filament preset profiles.",
            empty_object_schema(),
            "read_only",
            false,
        ),
        cmd(
            "print.slice",
            "Slice a local 3D model into a .gcode.3mf archive, resolving optional color hints to a loaded AMS tray.",
            object_schema(
                json!({
                    "model": { "type": "string" },
                    "printer_id": { "type": "string" },
                    "color": { "type": "string" },
                    "material": { "type": "string" },
                    "output_path": { "type": "string" },
                    "use_ams": { "type": "boolean" },
                    "part_filaments": { "type": "array", "items": { "type": "string" } }
                }),
                &["model"],
            ),
            "write",
            false,
        ),
        cmd(
            "print.start_job",
            "Upload a sliced .gcode.3mf file to the printer and start printing.",
            object_schema(
                json!({
                    "printer_id": { "type": "string" },
                    "file": { "type": "string" },
                    "plate_index": { "type": "integer", "minimum": 1 },
                    "ams_id": { "type": "integer", "minimum": 0 },
                    "slot_id": { "type": "integer", "minimum": 0 },
                    "use_ams": { "type": "boolean" }
                }),
                &["file"],
            ),
            "physical",
            true,
        ),
        cmd(
            "print.pause_job",
            "Pause the currently running print job.",
            object_schema(
                json!({ "printer_id": { "type": "string" } }),
                &[],
            ),
            "write",
            false,
        ),
        cmd(
            "print.resume_job",
            "Resume a paused print job.",
            object_schema(
                json!({ "printer_id": { "type": "string" } }),
                &[],
            ),
            "write",
            false,
        ),
        cmd(
            "print.cancel_job",
            "Cancel and stop the active print job.",
            object_schema(
                json!({ "printer_id": { "type": "string" } }),
                &[],
            ),
            "physical",
            true,
        ),
        cmd(
            "print.set_temperatures",
            "Set nozzle, bed, or chamber target temperatures within hardware safety caps.",
            object_schema(
                json!({
                    "printer_id": { "type": "string" },
                    "extruder_index": { "type": "integer", "minimum": 0 },
                    "nozzle_c": { "type": "integer", "minimum": 0 },
                    "bed_c": { "type": "integer", "minimum": 0 },
                    "chamber_c": { "type": "integer", "minimum": 0 }
                }),
                &[],
            ),
            "physical",
            false,
        ),
        cmd(
            "print.set_speed",
            "Set the printer speed profile (silent, standard, sport, ludicrous).",
            object_schema(
                json!({
                    "printer_id": { "type": "string" },
                    "speed": { "type": "string", "enum": ["silent", "standard", "sport", "ludicrous"] }
                }),
                &["speed"],
            ),
            "write",
            false,
        ),
        cmd(
            "print.control_aux",
            "Control printer auxiliary peripherals such as chamber lighting.",
            object_schema(
                json!({
                    "printer_id": { "type": "string" },
                    "chamber_light": { "type": "string", "enum": ["on", "off", "flashing"] }
                }),
                &[],
            ),
            "write",
            false,
        ),
    ];

    AbilityManifest {
        commands,
        events: vec![EventSpec {
            topic: PRINT_STATUS_STATE_KEY.to_owned(),
            description: "Live read-only printer telemetry and AMS state snapshot.".to_owned(),
        }],
        surfaces: vec![SurfaceSpec {
            surface: "print".to_owned(),
            path: Some("view".to_owned()),
            title: "Print".to_owned(),
            description: "Read-only printer camera viewport and telemetry strip.".to_owned(),
            route_params: vec!["device_id".to_owned()],
        }],
    }
}

/// Builds a compact `print.status` JSON payload matching `owo-mux`'s `PrintViewState` schema
/// and guaranteed to serialize within `<= 4_096` bytes.
#[must_use]
pub fn build_print_view_state_payload(
    device_id: &str,
    device_name: &str,
    telemetry: Option<&PrinterTelemetry>,
) -> Map<String, Value> {
    let mut map = Map::new();
    map.insert("device_id".to_owned(), Value::String(device_id.to_owned()));
    map.insert(
        "device_name".to_owned(),
        Value::String(device_name.to_owned()),
    );

    let Some(t) = telemetry else {
        map.insert("state".to_owned(), Value::String("offline".to_owned()));
        map.insert("ams".to_owned(), Value::Array(Vec::new()));
        return map;
    };

    let state = match t.gcode_state.as_str() {
        "running" => "printing",
        "pause" => "paused",
        other => other,
    };
    map.insert("state".to_owned(), Value::String(state.to_owned()));
    map.insert(
        "stage".to_owned(),
        Value::String(t.gcode_state.as_str().to_owned()),
    );
    if let Some(pct) = t.print_percent {
        map.insert("progress_pct".to_owned(), json!(pct.min(100)));
    }
    if let Some(cur) = t.layer_num {
        map.insert("layer_current".to_owned(), json!(cur));
    }
    if let Some(tot) = t.total_layer_num {
        map.insert("layer_total".to_owned(), json!(tot));
    }
    if let Some(rem) = t.remaining_minutes {
        map.insert("remaining_mins".to_owned(), json!(rem));
    }
    if let Some(active_noz) = t.nozzles.iter().find(|n| n.is_active).or_else(|| t.nozzles.first()) {
        map.insert("nozzle_c".to_owned(), json!(active_noz.temp_c));
        map.insert("nozzle_target_c".to_owned(), json!(active_noz.target_temp_c));
    }
    if let Some(bed) = t.bed_temp_c {
        map.insert("bed_c".to_owned(), json!(bed));
    }
    if let Some(bed_t) = t.bed_target_temp_c {
        map.insert("bed_target_c".to_owned(), json!(bed_t));
    }
    if let Some(job) = t.subtask_name.as_deref().or(t.gcode_file.as_deref()) {
        let trimmed = job.trim();
        if !trimmed.is_empty() {
            let capped: String = trimmed.chars().take(128).collect();
            map.insert("active_job".to_owned(), Value::String(capped));
        }
    }

    let mut ams_slots = Vec::new();
    for unit in &t.ams_units {
        for tray in &unit.trays {
            if ams_slots.len() >= 16 {
                break;
            }
            let slot_num = unit.id.saturating_mul(4).saturating_add(tray.id).saturating_add(1);
            let material = tray.material.as_deref().unwrap_or("PLA");
            let raw_color = tray.color_rgba.as_deref().unwrap_or("CCCCCCFF");
            let color_hex = normalize_hex_color(raw_color);
            let mut slot_obj = Map::new();
            slot_obj.insert("slot".to_owned(), json!(slot_num));
            slot_obj.insert("material".to_owned(), Value::String(material.to_owned()));
            slot_obj.insert("color".to_owned(), Value::String(color_hex));
            if let Some(rem) = tray.remain_percent {
                slot_obj.insert("remaining_pct".to_owned(), json!(rem.min(100)));
            }
            ams_slots.push(Value::Object(slot_obj));
        }
    }
    map.insert("ams".to_owned(), Value::Array(ams_slots));

    if let Some(code) = t.print_error {
        map.insert(
            "print_error".to_owned(),
            Value::String(format_print_error_hex(code)),
        );
    }

    if !t.hms_alerts.is_empty() {
        let alerts: Vec<Value> = t
            .hms_alerts
            .iter()
            .take(MAX_STATUS_HMS_ALERTS)
            .map(|alert| {
                let mut obj = Map::new();
                obj.insert(
                    "code".to_owned(),
                    Value::String(format_hms_code(alert.attr, alert.code)),
                );
                obj.insert(
                    "severity".to_owned(),
                    Value::String(alert.severity.as_str().to_owned()),
                );
                if let Some(msg) = alert.message.as_deref() {
                    let trimmed = msg.trim();
                    if !trimmed.is_empty() {
                        let capped: String = trimmed
                            .chars()
                            .take(MAX_STATUS_HMS_MESSAGE_CHARS)
                            .collect();
                        obj.insert("message".to_owned(), Value::String(capped));
                    }
                }
                Value::Object(obj)
            })
            .collect();
        map.insert("hms_alerts".to_owned(), Value::Array(alerts));
    }

    // Enforce the <= 4_096 B StateTable cap defensively: trim hms_alerts before dropping ams.
    while serde_json::to_vec(&map).map_or(true, |v| v.len() > PRINT_STATE_MAX_BYTES) {
        if let Some(alerts) = map.get_mut("hms_alerts").and_then(Value::as_array_mut) {
            alerts.pop();
            if alerts.is_empty() {
                map.remove("hms_alerts");
            }
        } else {
            map.insert("ams".to_owned(), Value::Array(Vec::new()));
            break;
        }
    }
    map
}

fn format_print_error_hex(code: NonZeroU64) -> String {
    let raw = code.get();
    if raw <= u64::from(u32::MAX) {
        format!("{raw:08X}")
    } else {
        format!("{raw:016X}")
    }
}

fn normalize_hex_color(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('#');
    if trimmed.len() >= 6 && trimmed[0..6].bytes().all(|b| b.is_ascii_hexdigit()) {
        format!("#{}", trimmed[0..6].to_ascii_uppercase())
    } else {
        "#CCCCCC".to_owned()
    }
}

/// Error returned by `PrintService::handle_call`.
#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("invalid_params: {0}")]
    InvalidParams(String),
    #[error("method_not_found: {0}")]
    MethodNotFound(String),
    #[error("unavailable: {0}")]
    NotFound(String),
    #[error("policy_denied: {0}")]
    PolicyDenied(String),
    #[error("failed: {0}")]
    Failed(String),
}

impl ServiceError {
    /// Returns the canonical `owo-ctl` `SCREAMING_SNAKE_CASE` `ErrorCode` wire string.
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidParams(_) => "INVALID_PARAMS",
            Self::MethodNotFound(_) => "METHOD_NOT_FOUND",
            Self::NotFound(_) => "UNAVAILABLE",
            Self::PolicyDenied(_) => "POLICY_DENIED",
            Self::Failed(_) => "INTERNAL_ERROR",
        }
    }

    /// Maps a backend [`crate::core::error::PrintError`] into a wire [`ServiceError`], preserving
    /// `POLICY_DENIED` for macOS Local Network privacy blocks.
    #[must_use]
    pub fn from_print_error(err: crate::core::error::PrintError) -> Self {
        match err {
            crate::core::error::PrintError::LocalNetworkDenied(msg) => Self::PolicyDenied(msg),
            other => Self::Failed(other.to_string()),
        }
    }
}

/// Registered printer entry inside `PrintService`.
pub struct PrinterEntry {
    pub id: String,
    pub name: String,
    pub model: String,
    pub backend: Arc<dyn PrinterBackend>,
}

impl PrinterEntry {
    /// Parses `self.model` into a typed [`PrinterModel`].
    #[must_use]
    pub fn parsed_model(&self) -> PrinterModel {
        PrinterModel::parse(&self.model)
    }

    /// Derives per-model hardware heater safety ceilings for this printer.
    #[must_use]
    pub fn temp_caps(&self) -> TempCaps {
        TempCaps::for_model(&self.parsed_model())
    }
}

/// Core `owo-printd` service handling all 13 `AbilityManifest` actions.
pub struct PrintService {
    printers: BTreeMap<String, PrinterEntry>,
    default_printer_id: Option<String>,
    models: ModelLibrary,
    slicer: Option<Arc<dyn SlicerBackend>>,
    profiles_dir: Option<PathBuf>,
    shm_camera: Option<Arc<ShmCameraWriter>>,
}

impl PrintService {
    /// Creates a new `PrintService` backed by a `ModelLibrary`.
    #[must_use]
    pub fn new(models: ModelLibrary) -> Self {
        Self {
            printers: BTreeMap::new(),
            default_printer_id: None,
            models,
            slicer: None,
            profiles_dir: None,
            shm_camera: None,
        }
    }

    /// Registers a printer backend; the first registered printer becomes the default.
    pub fn register_printer(&mut self, entry: PrinterEntry) {
        if self.default_printer_id.is_none() {
            self.default_printer_id = Some(entry.id.clone());
        }
        self.printers.insert(entry.id.clone(), entry);
    }

    /// Sets the headless slicer backend.
    pub fn set_slicer(&mut self, slicer: Arc<dyn SlicerBackend>) {
        self.slicer = Some(slicer);
    }

    /// Sets the local slicer profiles directory.
    pub fn set_profiles_dir(&mut self, dir: PathBuf) {
        self.profiles_dir = Some(dir);
    }

    /// Attaches a `ShmCameraWriter` for camera frame status reporting.
    pub fn set_shm_camera(&mut self, writer: Arc<ShmCameraWriter>) {
        self.shm_camera = Some(writer);
    }

    /// Returns a live telemetry watch receiver for the default (or first) registered printer.
    #[must_use]
    pub fn default_telemetry_receiver(
        &self,
    ) -> Option<tokio::sync::watch::Receiver<Option<PrinterTelemetry>>> {
        self.default_printer_id
            .as_deref()
            .and_then(|id| self.printers.get(id))
            .or_else(|| self.printers.values().next())
            .map(|entry| entry.backend.telemetry_receiver())
    }

    /// Returns the compact `print.status` payload for the default (or first) printer.
    #[must_use]
    pub fn current_status_payload(&self) -> Map<String, Value> {
        if let Some(entry) = self
            .default_printer_id
            .as_deref()
            .and_then(|id| self.printers.get(id))
            .or_else(|| self.printers.values().next())
        {
            let telemetry = entry.backend.telemetry_receiver().borrow().clone();
            build_print_view_state_payload(&entry.id, &entry.name, telemetry.as_ref())
        } else {
            build_print_view_state_payload("default", "Printer", None)
        }
    }

    fn resolve_printer(&self, args: &Map<String, Value>) -> Result<&PrinterEntry, ServiceError> {
        self.resolve_optional_printer(args)?
            .ok_or_else(|| ServiceError::NotFound("no printers configured".to_owned()))
    }

    /// Dispatches a `service.call` action (accepting `"print.<action>"` or `"<action>"`).
    pub async fn handle_call(
        &self,
        action: &str,
        args: &Map<String, Value>,
    ) -> Result<Map<String, Value>, ServiceError> {
        let canonical = action.strip_prefix("print.").unwrap_or(action);
        match canonical {
            "list_printers" => Ok(self.call_list_printers()),
            "get_status" => self.call_get_status(args),
            "get_camera_frame" => self.call_get_camera_frame(args),
            "list_models" => self.call_list_models(args),
            "list_profiles" => self.call_list_profiles(),
            "slice" => self.call_slice(args),
            "start_job" => self.call_start_job(args).await,
            "pause_job" => self.call_simple_cmd(args, PrinterCommand::Pause, "paused").await,
            "resume_job" => self.call_simple_cmd(args, PrinterCommand::Resume, "resumed").await,
            "cancel_job" => self.call_simple_cmd(args, PrinterCommand::Stop, "cancelled").await,
            "set_temperatures" => self.call_set_temperatures(args).await,
            "set_speed" => self.call_set_speed(args).await,
            "control_aux" => self.call_control_aux(args).await,
            other => Err(ServiceError::MethodNotFound(format!(
                "unknown print action '{other}'"
            ))),
        }
    }

    fn call_list_printers(&self) -> Map<String, Value> {
        let list: Vec<Value> = self
            .printers
            .values()
            .map(|p| {
                let telem = p.backend.telemetry_receiver().borrow().clone();
                let state = telem
                    .as_ref()
                    .map_or("offline", |t| t.gcode_state.as_str());
                json!({
                    "id": p.id,
                    "name": p.name,
                    "model": p.model,
                    "state": state,
                })
            })
            .collect();
        let mut out = Map::new();
        out.insert("printers".to_owned(), Value::Array(list));
        out
    }

    fn call_get_status(&self, args: &Map<String, Value>) -> Result<Map<String, Value>, ServiceError> {
        let entry = self.resolve_printer(args)?;
        let telemetry = entry.backend.telemetry_receiver().borrow().clone();
        Ok(build_print_view_state_payload(
            &entry.id,
            &entry.name,
            telemetry.as_ref(),
        ))
    }

    fn call_get_camera_frame(
        &self,
        args: &Map<String, Value>,
    ) -> Result<Map<String, Value>, ServiceError> {
        let entry = self.resolve_printer(args)?;
        let mut out = Map::new();
        out.insert("printer_id".to_owned(), Value::String(entry.id.clone()));
        if let Some(ref writer) = self.shm_camera
            && let Some(frame) = writer.read_latest_frame()
        {
            out.insert("available".to_owned(), Value::Bool(true));
            out.insert("width".to_owned(), json!(frame.width));
            out.insert("height".to_owned(), json!(frame.height));
            out.insert("timestamp_ms".to_owned(), json!(frame.timestamp_ms));
            out.insert("format".to_owned(), Value::String("owor_rgba8".to_owned()));
            out.insert("seq".to_owned(), json!(writer.seq()));
            return Ok(out);
        }
        out.insert("available".to_owned(), Value::Bool(false));
        Ok(out)
    }

    fn call_list_models(&self, args: &Map<String, Value>) -> Result<Map<String, Value>, ServiceError> {
        let query = args.get("query").and_then(Value::as_str);
        let models = self
            .models
            .list_models(query)
            .map_err(|e| ServiceError::Failed(e.to_string()))?;
        let mut out = Map::new();
        out.insert(
            "models".to_owned(),
            serde_json::to_value(models).map_err(|e| ServiceError::Failed(e.to_string()))?,
        );
        Ok(out)
    }

    fn call_list_profiles(&self) -> Result<Map<String, Value>, ServiceError> {
        let mut profiles = Vec::new();
        if let Some(ref dir) = self.profiles_dir
            && dir.is_dir()
        {
            collect_json_profiles(dir, dir, 0, &mut profiles);
        }
        profiles.sort();
        let mut out = Map::new();
        out.insert(
            "profiles".to_owned(),
            Value::Array(profiles.into_iter().map(Value::String).collect()),
        );
        Ok(out)
    }

    fn resolve_optional_printer(
        &self,
        args: &Map<String, Value>,
    ) -> Result<Option<&PrinterEntry>, ServiceError> {
        if let Some(id) = args.get("printer_id").and_then(Value::as_str) {
            return self
                .printers
                .get(id)
                .map(Some)
                .ok_or_else(|| ServiceError::NotFound(format!("unknown printer_id '{id}'")));
        }
        Ok(self
            .default_printer_id
            .as_deref()
            .and_then(|id| self.printers.get(id))
            .or_else(|| self.printers.values().next()))
    }

    fn resolve_slice_presets(
        &self,
        model: &PrinterModel,
    ) -> Result<(Vec<PathBuf>, Vec<PathBuf>), ServiceError> {
        if !matches!(model, PrinterModel::H2C) {
            return Ok((Vec::new(), Vec::new()));
        }
        let seeded = if let Some(ref dir) = self.profiles_dir {
            let root = if dir.file_name() == Some(OsStr::new("h2c")) {
                dir.clone()
            } else {
                dir.join("h2c")
            };
            seed_h2c_presets(&root).map_err(|e| ServiceError::Failed(e.to_string()))?
        } else {
            seed_default_h2c_presets().map_err(|e| ServiceError::Failed(e.to_string()))?
        };
        Ok((vec![seeded.machine, seeded.process], vec![seeded.filament]))
    }

    fn call_slice(&self, args: &Map<String, Value>) -> Result<Map<String, Value>, ServiceError> {
        let slicer = self
            .slicer
            .as_ref()
            .ok_or_else(|| ServiceError::Failed("no slicer backend configured".to_owned()))?;
        let model_arg = args
            .get("model")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ServiceError::InvalidParams("missing required 'model' argument".to_owned()))?;

        // Resolve either an existing path or a query/name in the local model library.
        let model_path = {
            let candidate = PathBuf::from(model_arg);
            if candidate.is_file() {
                candidate
            } else {
                let matches = self
                    .models
                    .list_models(Some(model_arg))
                    .map_err(|e| ServiceError::Failed(e.to_string()))?;
                matches
                    .into_iter()
                    .next()
                    .map(|m| m.path)
                    .ok_or_else(|| {
                        ServiceError::NotFound(format!("no local model matches '{model_arg}'"))
                    })?
            }
        };

        // Optional per-part filament overrides staged into a private 0700 StagingDir via model_settings.rs.
        let part_filaments = parse_part_filaments(args)?;
        let staged_model = if part_filaments.is_empty() {
            None
        } else {
            Some(stage_part_filaments_3mf(&model_path, &part_filaments)?)
        };
        let effective_model_path = staged_model
            .as_ref()
            .map_or_else(|| model_path.clone(), |(_, path)| path.clone());

        // Optional color hint resolved against the printer's loaded AMS/external trays.
        let color_hint = args
            .get("color")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let material_hint = args
            .get("material")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let use_ams_hint = parse_optional_bool(args, "use_ams")?;

        let target_printer = if color_hint.is_some() {
            Some(self.resolve_printer(args)?)
        } else {
            self.resolve_optional_printer(args)?
        };
        let target_model = target_printer
            .map(PrinterEntry::parsed_model)
            .unwrap_or(PrinterModel::H2C);
        let live_telemetry = target_printer
            .and_then(|entry| entry.backend.telemetry_receiver().borrow().clone());

        let matched_tray_json = if let Some(color) = color_hint {
            let telemetry = live_telemetry.as_ref().ok_or_else(|| {
                ServiceError::Failed("printer telemetry unavailable for color matching".to_owned())
            })?;
            let mut trays = loaded_trays(telemetry, None)
                .map_err(|e| ServiceError::Failed(e.to_string()))?;
            if use_ams_hint == Some(false) {
                trays.retain(|tray| matches!(tray.source, TraySource::External));
            }
            let m = match_tray_by_color(&trays, color, material_hint)
                .map_err(|e| ServiceError::InvalidParams(e.to_string()))?;
            let (ams_id, slot_id) = tray_source_ids(m.source);
            Some(json!({
                "ams_id": ams_id,
                "slot_id": slot_id,
                "material": m.material,
                "color": m.color,
                "delta_e": m.delta_e,
            }))
        } else if use_ams_hint != Some(false) {
            live_telemetry
                .as_ref()
                .and_then(|telem| default_ams_tray_from_telemetry(telem, material_hint))
                .map(|tray| {
                    let (ams_id, slot_id) = tray_source_ids(tray.source);
                    json!({
                        "ams_id": ams_id,
                        "slot_id": slot_id,
                        "material": tray.material,
                        "color": tray.color,
                        "default_selected": true,
                    })
                })
        } else {
            None
        };

        let output_path = match args.get("output_path") {
            None | Some(Value::Null) => {
                let stem = model_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("sliced");
                let temp_dir = std::env::var_os("DARWIN_USER_TEMP_DIR")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(std::env::temp_dir);
                unique_slice_output_path(&temp_dir, stem)
                    .map_err(|e| ServiceError::Failed(e.to_string()))?
            }
            Some(raw_out) => {
                let out_str = raw_out
                    .as_str()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        ServiceError::InvalidParams(
                            "'output_path' must be a non-empty string".to_owned(),
                        )
                    })?;
                canonicalize_output_path(Path::new(out_str))
                    .map_err(|e| ServiceError::InvalidParams(e.to_string()))?
            }
        };

        let (settings_files, filament_files) = self.resolve_slice_presets(&target_model)?;
        let mut req = SliceRequest::new(vec![effective_model_path], output_path);
        req.settings_files = settings_files;
        req.filament_files = filament_files;
        req.arrange = Some(true);
        req.ensure_on_bed = true;

        let mut slice_out = slicer
            .slice(&req)
            .map_err(|e| ServiceError::Failed(e.to_string()))?;

        let slot_plan = live_telemetry
            .as_ref()
            .zip(slice_out.manifest.plates.first())
            .and_then(|(telem, plate)| {
                plan_vortek_slots_for_plate(
                    &target_model,
                    telem,
                    plate,
                    slice_out.manifest.project_settings.as_ref(),
                    use_ams_hint == Some(false),
                )
                .ok()
                .flatten()
            });

        // Strip raw thumbnail PNG bytes before serializing manifest into the JSON response.
        for plate in &mut slice_out.manifest.plates {
            plate.thumbnail = None;
        }
        let manifest_json = serde_json::to_value(&slice_out.manifest)
            .map_err(|e| ServiceError::Failed(e.to_string()))?;

        let mut out = Map::new();
        out.insert(
            "output_path".to_owned(),
            Value::String(slice_out.output_path.display().to_string()),
        );
        out.insert("duration_ms".to_owned(), json!(slice_out.duration_ms));
        out.insert("slicer_kind".to_owned(), json!(slice_out.slicer_kind));
        out.insert("manifest".to_owned(), manifest_json);
        if let Some(matched) = matched_tray_json {
            out.insert("matched_tray".to_owned(), matched);
        }
        if let Some(plan) = slot_plan {
            out.insert("slot_plan".to_owned(), json!(plan));
        }
        Ok(out)
    }

    async fn call_start_job(
        &self,
        args: &Map<String, Value>,
    ) -> Result<Map<String, Value>, ServiceError> {
        let entry = self.resolve_printer(args)?;
        let file_arg = args
            .get("file")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ServiceError::InvalidParams("missing required 'file' argument".to_owned()))?;
        let plate_index = parse_plate_index(args)?;
        let use_ams_arg = parse_optional_bool(args, "use_ams")?;
        let explicit_mapping = parse_explicit_ams_mapping(args)?;

        if let Some(ref mapping) = explicit_mapping {
            if use_ams_arg == Some(true) && !mapping.uses_ams() {
                return Err(ServiceError::InvalidParams(
                    "cannot set use_ams=true when mapping targets only the external spool (254, 254)"
                        .to_owned(),
                ));
            }
            if use_ams_arg == Some(false) && mapping.uses_ams() {
                return Err(ServiceError::InvalidParams(
                    "cannot set use_ams=false when explicit mapping targets an AMS tray"
                        .to_owned(),
                ));
            }
        }

        // Pre-upload local .gcode.3mf safety check offloaded to blocking pool (O_NOFOLLOW | O_NONBLOCK).
        let temp_caps = entry.temp_caps();
        let file_arg_owned = file_arg.to_owned();
        let read_manifest = explicit_mapping.is_none() && use_ams_arg != Some(false);
        let validated_local = tokio::task::spawn_blocking(move || {
            validate_local_job_archive(&file_arg_owned, plate_index, &temp_caps, read_manifest)
        })
        .await
        .map_err(|e| ServiceError::Failed(format!("pre-upload safety check task failed: {e}")))??;

        // Resolve and pre-validate final AMS mapping & use_ams BEFORE performing FTPS upload.
        let telemetry = entry.backend.telemetry_receiver().borrow().clone();
        let (ams_mapping, use_ams) = if let Some(mapping) = explicit_mapping {
            let use_ams = use_ams_arg.unwrap_or_else(|| mapping.uses_ams());
            (Some(mapping), use_ams)
        } else if use_ams_arg == Some(false) {
            (None, false)
        } else {
            let plate_for_plan = validated_local
                .as_ref()
                .and_then(|v| v.manifest.as_ref())
                .and_then(|m| {
                    m.plates
                        .iter()
                        .find(|p| p.index == plate_index)
                        .map(|plate| (plate, m.project_settings.as_ref()))
                });

            let planned = match (telemetry.as_ref(), plate_for_plan) {
                (Some(telem), Some((plate, settings))) => plan_vortek_slots_for_plate(
                    &entry.parsed_model(),
                    telem,
                    plate,
                    settings,
                    false,
                )?,
                _ => None,
            };

            if let Some(plan) = planned {
                if use_ams_arg == Some(true) && !plan.use_ams {
                    return Err(ServiceError::InvalidParams(
                        "use_ams=true requested but planned slot mapping uses external spool only"
                            .to_owned(),
                    ));
                }
                let use_ams = use_ams_arg.unwrap_or(plan.use_ams);
                (Some(plan.mapping), use_ams)
            } else {
                // Never silently downgrade a multi-filament plate to a 1-slot AMS fallback.
                if plate_for_plan.is_some_and(|(p, _)| p.filaments.len() > 1) {
                    return Err(ServiceError::InvalidParams(
                        "multi-filament plate requires explicit AMS mapping or full printer topology telemetry"
                            .to_owned(),
                    ));
                }
                if let Some(tray) = telemetry
                    .as_ref()
                    .and_then(|telem| default_ams_tray_from_telemetry(telem, None))
                {
                    let (ams_id, slot_id) = tray_source_ids(tray.source);
                    let mapping =
                        AmsMapping::from_slot_refs_auto(vec![AmsSlotRef { ams_id, slot_id }])
                            .map_err(|e| ServiceError::InvalidParams(e.to_string()))?;
                    (Some(mapping), true)
                } else {
                    (None, use_ams_arg.unwrap_or(false))
                }
            }
        };

        if let (Some(mapping), Some(telem)) = (&ams_mapping, &telemetry) {
            mapping
                .validate(&telem.ams_units, telem.vt_tray.is_some())
                .map_err(|e| ServiceError::InvalidParams(e.to_string()))?;
        }

        let remote_file = if let Some(local) = validated_local {
            let uploaded = entry
                .backend
                .upload_3mf(
                    local.file,
                    UploadTarget {
                        remote_filename: local.filename,
                        remote_dir: None,
                    },
                    plate_index,
                    Box::new(|_, _| {}),
                )
                .await
                .map_err(ServiceError::from_print_error)?;
            uploaded.project_url
        } else {
            file_arg.to_owned()
        };

        entry
            .backend
            .send_command(PrinterCommand::StartProjectFile(ProjectFileRequest {
                file: remote_file.clone(),
                plate_index,
                use_ams,
                ams_mapping: ams_mapping.clone(),
                bed_leveling: true,
                flow_calibration: false,
                vibration_calibration: false,
                layer_inspect: false,
                timelapse: false,
            }))
            .await
            .map_err(ServiceError::from_print_error)?;

        let mut out = Map::new();
        out.insert("status".to_owned(), Value::String("started".to_owned()));
        out.insert("printer_id".to_owned(), Value::String(entry.id.clone()));
        out.insert("file".to_owned(), Value::String(remote_file));
        out.insert("plate_index".to_owned(), json!(plate_index));
        out.insert("use_ams".to_owned(), Value::Bool(use_ams));
        if let Some(mapping) = ams_mapping {
            out.insert("ams_mapping".to_owned(), json!(mapping));
        }
        Ok(out)
    }

    async fn call_simple_cmd(
        &self,
        args: &Map<String, Value>,
        cmd: PrinterCommand,
        status_label: &str,
    ) -> Result<Map<String, Value>, ServiceError> {
        let entry = self.resolve_printer(args)?;
        entry
            .backend
            .send_command(cmd)
            .await
            .map_err(ServiceError::from_print_error)?;
        let mut out = Map::new();
        out.insert("status".to_owned(), Value::String(status_label.to_owned()));
        out.insert("printer_id".to_owned(), Value::String(entry.id.clone()));
        Ok(out)
    }

    async fn call_set_temperatures(
        &self,
        args: &Map<String, Value>,
    ) -> Result<Map<String, Value>, ServiceError> {
        let entry = self.resolve_printer(args)?;
        let temp_caps = entry.temp_caps();

        // Validate every requested heater cap upfront so a rejected target never partially heats.
        let parse_heater = |key: &str,
                            validate: fn(&TempCaps, f64) -> Result<u16, crate::core::error::PrintError>|
         -> Result<Option<u16>, ServiceError> {
            match args.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(raw) => {
                    let val = raw.as_f64().ok_or_else(|| {
                        ServiceError::InvalidParams(format!("{key} must be a number"))
                    })?;
                    validate(&temp_caps, val)
                        .map(Some)
                        .map_err(|e| ServiceError::InvalidParams(e.to_string()))
                }
            }
        };

        let nozzle_target = if let Some(target_c) = parse_heater("nozzle_c", TempCaps::validate_nozzle)? {
            let extruder_index = match args.get("extruder_index") {
                None | Some(Value::Null) => 0,
                Some(raw_ext) => raw_ext
                    .as_u64()
                    .and_then(|v| u8::try_from(v).ok())
                    .ok_or_else(|| {
                        ServiceError::InvalidParams("extruder_index out of range".to_owned())
                    })?,
            };
            Some((extruder_index, target_c))
        } else {
            None
        };
        let bed_target = parse_heater("bed_c", TempCaps::validate_bed)?;
        let chamber_target = parse_heater("chamber_c", TempCaps::validate_chamber)?;

        if nozzle_target.is_none() && bed_target.is_none() && chamber_target.is_none() {
            return Err(ServiceError::InvalidParams(
                "specify at least one of nozzle_c, bed_c, or chamber_c".to_owned(),
            ));
        }

        let mut applied = Map::new();
        if let Some((extruder_index, target_c)) = nozzle_target {
            entry
                .backend
                .send_command(PrinterCommand::SetNozzleTemp {
                    extruder_index,
                    target_c,
                })
                .await
                .map_err(ServiceError::from_print_error)?;
            applied.insert("nozzle_c".to_owned(), json!(target_c));
        }
        if let Some(target_c) = bed_target {
            entry
                .backend
                .send_command(PrinterCommand::SetBedTemp { target_c })
                .await
                .map_err(ServiceError::from_print_error)?;
            applied.insert("bed_c".to_owned(), json!(target_c));
        }
        if let Some(target_c) = chamber_target {
            entry
                .backend
                .send_command(PrinterCommand::SetChamberTemp { target_c })
                .await
                .map_err(ServiceError::from_print_error)?;
            applied.insert("chamber_c".to_owned(), json!(target_c));
        }
        applied.insert("printer_id".to_owned(), Value::String(entry.id.clone()));
        Ok(applied)
    }

    async fn call_set_speed(
        &self,
        args: &Map<String, Value>,
    ) -> Result<Map<String, Value>, ServiceError> {
        let entry = self.resolve_printer(args)?;
        let speed_str = args
            .get("speed")
            .and_then(Value::as_str)
            .ok_or_else(|| ServiceError::InvalidParams("missing required 'speed' argument".to_owned()))?;
        let profile = match speed_str.trim().to_ascii_lowercase().as_str() {
            "silent" => SpeedProfile::Silent,
            "standard" => SpeedProfile::Standard,
            "sport" => SpeedProfile::Sport,
            "ludicrous" => SpeedProfile::Ludicrous,
            other => {
                return Err(ServiceError::InvalidParams(format!(
                    "invalid speed profile '{other}'"
                )));
            }
        };
        entry
            .backend
            .send_command(PrinterCommand::SetSpeedProfile(profile))
            .await
            .map_err(ServiceError::from_print_error)?;
        let mut out = Map::new();
        out.insert("printer_id".to_owned(), Value::String(entry.id.clone()));
        out.insert("speed".to_owned(), json!(profile));
        Ok(out)
    }

    async fn call_control_aux(
        &self,
        args: &Map<String, Value>,
    ) -> Result<Map<String, Value>, ServiceError> {
        let entry = self.resolve_printer(args)?;
        let light_str = args
            .get("chamber_light")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ServiceError::InvalidParams("missing 'chamber_light' argument".to_owned())
            })?;
        let mode = LightMode::parse(light_str);
        entry
            .backend
            .send_command(PrinterCommand::SetLight {
                node: "chamber_light".to_owned(),
                mode: mode.clone(),
            })
            .await
            .map_err(ServiceError::from_print_error)?;
        let mut out = Map::new();
        out.insert("printer_id".to_owned(), Value::String(entry.id.clone()));
        out.insert("chamber_light".to_owned(), json!(mode));
        Ok(out)
    }
}

struct ValidatedLocalJob {
    file: File,
    filename: String,
    manifest: Option<SlicedArchiveManifest>,
}

fn tray_source_ids(source: TraySource) -> (u8, u8) {
    match source {
        TraySource::Ams { ams_id, slot_id } => (ams_id, slot_id),
        TraySource::External => (254, 254),
    }
}

fn parse_optional_bool(args: &Map<String, Value>, key: &str) -> Result<Option<bool>, ServiceError> {
    match args.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(ServiceError::InvalidParams(format!(
            "'{key}' must be a boolean"
        ))),
    }
}

fn parse_plate_index(args: &Map<String, Value>) -> Result<u32, ServiceError> {
    let raw = match args.get("plate_index") {
        None | Some(Value::Null) => return Ok(1),
        Some(v) => v,
    };
    let value = raw
        .as_u64()
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v >= 1)
        .ok_or_else(|| {
            ServiceError::InvalidParams("plate_index must be an integer >= 1".to_owned())
        })?;
    Ok(value)
}

fn parse_explicit_ams_mapping(args: &Map<String, Value>) -> Result<Option<AmsMapping>, ServiceError> {
    let a = args.get("ams_id").filter(|v| !v.is_null());
    let s = args.get("slot_id").filter(|v| !v.is_null());
    match (a, s) {
        (None, None) => Ok(None),
        (Some(a_val), Some(s_val)) => {
            let ams_id = a_val
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| ServiceError::InvalidParams("ams_id out of range".to_owned()))?;
            let slot_id = s_val
                .as_u64()
                .and_then(|v| u8::try_from(v).ok())
                .ok_or_else(|| ServiceError::InvalidParams("slot_id out of range".to_owned()))?;
            let slot_ref = AmsSlotRef { ams_id, slot_id };
            if slot_ref.is_unused() {
                return Err(ServiceError::InvalidParams(
                    "unused sentinel (255, 255) cannot be used as a job's sole target".to_owned(),
                ));
            }
            let mapping = AmsMapping::from_slot_refs_auto(vec![slot_ref])
                .map_err(|e| ServiceError::InvalidParams(e.to_string()))?;
            Ok(Some(mapping))
        }
        _ => Err(ServiceError::InvalidParams(
            "ams_id and slot_id must be specified together".to_owned(),
        )),
    }
}

fn parse_part_filaments(args: &Map<String, Value>) -> Result<Vec<PartFilament>, ServiceError> {
    let raw = match args.get("part_filaments") {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(v) => v,
    };
    let items = raw.as_array().ok_or_else(|| {
        ServiceError::InvalidParams("'part_filaments' must be an array of '<object>=<filament>' strings".to_owned())
    })?;
    items
        .iter()
        .map(|item| {
            let s = item.as_str().ok_or_else(|| {
                ServiceError::InvalidParams("each part_filaments entry must be a string".to_owned())
            })?;
            PartFilament::from_str(s).map_err(|e| ServiceError::InvalidParams(e.to_string()))
        })
        .collect()
}

fn stage_part_filaments_3mf(
    model_path: &Path,
    part_filaments: &[PartFilament],
) -> Result<(StagingDir, PathBuf), ServiceError> {
    let objects = build_objects(model_path)
        .map_err(|e| ServiceError::InvalidParams(format!("cannot apply part_filaments: {e}")))?;
    let mut assignments = Vec::with_capacity(part_filaments.len());
    for pf in part_filaments {
        let matches: Vec<_> = objects.iter().filter(|obj| obj.name == pf.object).collect();
        match matches.as_slice() {
            [obj] => assignments.push(((*obj).clone(), pf.filament)),
            [] => {
                return Err(ServiceError::InvalidParams(format!(
                    "part_filaments references unknown 3MF object '{}'",
                    pf.object
                )));
            }
            _ => {
                return Err(ServiceError::InvalidParams(format!(
                    "part_filaments object '{}' is ambiguous in 3MF model",
                    pf.object
                )));
            }
        }
    }
    let xml = model_settings_config(&assignments)
        .map_err(|e| ServiceError::InvalidParams(e.to_string()))?;
    let staging = StagingDir::create(None)
        .map_err(|e| ServiceError::Failed(format!("staging directory unavailable: {e}")))?;
    let staged_path = staging.path().join("model.3mf");
    stage_with_model_settings(model_path, &staged_path, &xml)
        .map_err(|e| ServiceError::InvalidParams(e.to_string()))?;
    Ok((staging, staged_path))
}

fn default_ams_tray_from_telemetry(
    telemetry: &PrinterTelemetry,
    material_hint: Option<&str>,
) -> Option<LoadedTray> {
    let trays = loaded_trays(telemetry, None).ok()?;
    let ams_trays = trays
        .into_iter()
        .filter(|tray| matches!(tray.source, TraySource::Ams { .. }));
    if let Some(material) = material_hint {
        ams_trays
            .filter(|tray| tray.material.eq_ignore_ascii_case(material))
            .min_by_key(|tray| tray_source_ids(tray.source))
    } else {
        ams_trays.min_by_key(|tray| tray_source_ids(tray.source))
    }
}

/// Plans H2C Vortek / H2D / single-nozzle filament slots when full plate metadata and printer
/// topology telemetry are available.
///
/// Returns `Ok(None)` when metadata or topology telemetry is sparse (allowing safe single-color
/// fallback), and returns `Err(ServiceError::InvalidParams)` when `plan_filament_slots` rejects
/// a genuine hardware/material/nozzle incompatibility so safety errors are never silently dropped.
fn plan_vortek_slots_for_plate(
    model: &PrinterModel,
    telemetry: &PrinterTelemetry,
    plate: &SlicedPlateManifest,
    project_settings: Option<&ProjectSettingsSummary>,
    external_only: bool,
) -> Result<Option<SlotMappingPlan>, ServiceError> {
    if plate.filaments.is_empty() {
        return Ok(None);
    }
    let Ok(topology) = topology_from_telemetry(model, telemetry, None) else {
        return Ok(None);
    };
    let Ok(mut trays) = loaded_trays(telemetry, None) else {
        return Ok(None);
    };
    if external_only {
        trays.retain(|t| matches!(t.source, TraySource::External));
    }
    let Ok(filaments) = plate_filaments(plate, project_settings) else {
        return Ok(None);
    };
    match plan_filament_slots(&topology, &trays, &filaments, &[]) {
        Ok(plan) => Ok(Some(plan)),
        Err(
            err @ (SlotMapError::AbrasiveRequiresHardenedNozzle { .. }
            | SlotMapError::TemperatureExceedsHotendLimit { .. }
            | SlotMapError::MixedNozzleDiameter { .. }
            | SlotMapError::FeedUnavailable { .. }
            | SlotMapError::NoCompatibleHotend { .. }
            | SlotMapError::NoMatchingTray { .. }),
        ) => Err(ServiceError::InvalidParams(format!(
            "Vortek/AMS slot planning rejected plate: {err}"
        ))),
        Err(_) => Ok(None),
    }
}

fn validate_local_job_archive(
    file_arg: &str,
    plate_index: u32,
    temp_caps: &TempCaps,
    read_manifest: bool,
) -> Result<Option<ValidatedLocalJob>, ServiceError> {
    if file_arg.bytes().any(|b| b.is_ascii_control()) {
        return Err(ServiceError::InvalidParams(
            "job file path must not contain control characters".to_owned(),
        ));
    }
    let local_path = Path::new(file_arg);
    if local_path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(ServiceError::InvalidParams(
            "job file path must not contain '..' traversal".to_owned(),
        ));
    }
    if file_arg.starts_with("ftp:///") || file_arg.starts_with("file:///") {
        return Ok(None);
    }

    // Open directly with O_NOFOLLOW | O_NONBLOCK (rejects symlinks atomically and avoids FIFO DoS),
    // then inspect + upload through the same file descriptor (eliminates TOCTOU swap).
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(local_path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(libc::ELOOP) => {
            return Err(ServiceError::InvalidParams(
                "local job file must not be a symlink".to_owned(),
            ));
        }
        Err(e) => {
            return Err(ServiceError::Failed(format!(
                "failed to open local job file '{}': {e}",
                local_path.display()
            )));
        }
    };

    let meta = file
        .metadata()
        .map_err(|e| ServiceError::Failed(format!("failed to stat local job file: {e}")))?;
    if !meta.is_file() {
        return Err(ServiceError::InvalidParams(
            "local job path must be a regular file".to_owned(),
        ));
    }
    let archive_size = meta.len();

    let safety_report = inspect_plate_gcode_safety_reader(
        &mut file,
        archive_size,
        plate_index,
        SLICE_GCODE_FORBIDDEN_COMMANDS,
        &InspectLimits::default(),
    )
    .map_err(|e| ServiceError::InvalidParams(format!("pre-upload 3MF safety check failed: {e}")))?;
    safety_report
        .validate_against(temp_caps)
        .map_err(|e| ServiceError::InvalidParams(format!("pre-upload safety gate rejected job: {e}")))?;

    file.seek(SeekFrom::Start(0))
        .map_err(|e| ServiceError::Failed(format!("failed to rewind validated archive: {e}")))?;

    let manifest = if read_manifest {
        let parsed = inspect_3mf_reader(
            &mut file,
            archive_size,
            &InspectOptions {
                verify_md5: false,
                extract_thumbnails: false,
                require_sliced: false,
                ..InspectOptions::default()
            },
        )
        .ok();
        file.seek(SeekFrom::Start(0))
            .map_err(|e| ServiceError::Failed(format!("failed to rewind validated archive: {e}")))?;
        parsed
    } else {
        None
    };

    let filename = local_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("job.gcode.3mf")
        .to_owned();

    Ok(Some(ValidatedLocalJob {
        file,
        filename,
        manifest,
    }))
}

fn collect_json_profiles(root: &Path, dir: &Path, depth: u8, out: &mut Vec<String>) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() && depth < 2 {
            collect_json_profiles(root, &path, depth + 1, out);
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");
            out.push(rel);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::domain::{AmsUnit, FilamentTray, GcodeState, NozzleState};

    #[test]
    fn ability_manifest_registers_exact_13_tools() {
        let manifest = print_ability_manifest();
        assert_eq!(manifest.commands.len(), 13);
        let names: Vec<&str> = manifest.commands.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, PRINT_TOOL_NAMES);
    }

    #[test]
    fn ability_manifest_matches_owod_v2_contracts() -> Result<(), serde_json::Error> {
        let manifest = print_ability_manifest();

        assert_eq!(manifest.surfaces.len(), 1);
        let surf = &manifest.surfaces[0];
        assert_eq!(surf.surface, "print");
        assert_eq!(surf.path.as_deref(), Some("view"));
        // Verify surface ID satisfies owod `^[a-z0-9][a-z0-9_-]{0,31}$`.
        let surf_bytes = surf.surface.as_bytes();
        assert!(
            !surf_bytes.is_empty()
                && surf_bytes.len() <= 32
                && (surf_bytes[0].is_ascii_lowercase() || surf_bytes[0].is_ascii_digit())
                && surf_bytes[1..]
                    .iter()
                    .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
        );

        for cmd in &manifest.commands {
            assert!(
                matches!(
                    cmd.risk_tier.as_str(),
                    "read_only" | "write" | "privileged" | "physical"
                ),
                "unexpected risk_tier '{}' on {}",
                cmd.risk_tier,
                cmd.name
            );
            if matches!(
                cmd.name.as_str(),
                "print.list_printers"
                    | "print.get_status"
                    | "print.get_camera_frame"
                    | "print.list_models"
                    | "print.list_profiles"
            ) {
                assert_eq!(cmd.risk_tier, "read_only");
            }
            if matches!(
                cmd.name.as_str(),
                "print.start_job" | "print.cancel_job" | "print.set_temperatures"
            ) {
                assert_eq!(cmd.risk_tier, "physical");
            }
        }

        let json_val = serde_json::to_value(&manifest)?;
        assert_eq!(json_val["surfaces"][0]["surface"], json!("print"));
        assert_eq!(json_val["surfaces"][0]["path"], json!("view"));
        Ok(())
    }

    #[test]
    fn service_error_codes_are_canonical_screaming_snake_case() {
        let cases = [
            (ServiceError::InvalidParams("bad".to_owned()), "INVALID_PARAMS"),
            (ServiceError::MethodNotFound("nope".to_owned()), "METHOD_NOT_FOUND"),
            (ServiceError::NotFound("missing".to_owned()), "UNAVAILABLE"),
            (ServiceError::PolicyDenied("blocked".to_owned()), "POLICY_DENIED"),
            (ServiceError::Failed("boom".to_owned()), "INTERNAL_ERROR"),
        ];
        for (err, expected) in cases {
            assert_eq!(err.code(), expected);
            assert_ne!(err.code(), "NOT_FOUND");
            assert!(err.code().bytes().all(|b| b.is_ascii_uppercase() || b == b'_'));
        }
    }

    #[test]
    fn print_view_state_payload_fits_within_4096_bytes_and_matches_schema() -> Result<(), serde_json::Error> {
        let telemetry = PrinterTelemetry {
            gcode_state: GcodeState::Running,
            print_percent: Some(42),
            remaining_minutes: Some(18),
            layer_num: Some(120),
            total_layer_num: Some(285),
            subtask_name: Some("3DBenchy.gcode.3mf".to_owned()),
            bed_temp_c: Some(60.0),
            bed_target_temp_c: Some(60.0),
            nozzles: vec![NozzleState {
                index: 0,
                temp_c: 220.0,
                target_temp_c: 220.0,
                nozzle_type: "hardened_steel".to_owned(),
                nozzle_diameter_mm: 0.4,
                is_active: true,
            }],
            ams_units: vec![AmsUnit {
                id: 0,
                humidity_level: Some(2),
                temp_c: Some(26.0),
                trays: vec![FilamentTray {
                    id: 0,
                    material: Some("PLA".to_owned()),
                    color_rgba: Some("00AE42FF".to_owned()),
                    remain_percent: Some(85),
                    nozzle_temp_min_c: Some(190),
                    nozzle_temp_max_c: Some(230),
                    bed_temp_c: Some(60),
                    tag_uid: None,
                }],
            }],
            ..PrinterTelemetry::default()
        };

        let payload = build_print_view_state_payload("h2c-lab", "Bambu H2C", Some(&telemetry));
        let serialized = serde_json::to_vec(&payload)?;
        assert!(
            serialized.len() <= PRINT_STATE_MAX_BYTES,
            "payload size {} exceeds {PRINT_STATE_MAX_BYTES}",
            serialized.len()
        );
        assert_eq!(payload.get("device_id"), Some(&json!("h2c-lab")));
        assert_eq!(payload.get("state"), Some(&json!("printing")));
        assert_eq!(payload.get("progress_pct"), Some(&json!(42)));
        assert_eq!(payload.get("active_job"), Some(&json!("3DBenchy.gcode.3mf")));
        assert!(payload.get("print_error").is_none());
        assert!(payload.get("hms_alerts").is_none());
        Ok(())
    }

    #[test]
    fn print_view_state_surfaces_hms_alerts_within_budget() -> Result<(), serde_json::Error> {
        use crate::core::domain::{HmsAlert, HmsSeverity};

        let telemetry = PrinterTelemetry {
            gcode_state: GcodeState::Pause,
            print_error: NonZeroU64::new(0x0500_8051),
            hms_alerts: vec![HmsAlert {
                attr: 0x0500_8051,
                code: 0x0001_0001,
                severity: HmsSeverity::Fatal,
                message: Some("Build plate mismatch".to_owned()),
            }],
            ..PrinterTelemetry::default()
        };

        let payload = build_print_view_state_payload("h2c-lab", "Bambu H2C", Some(&telemetry));
        assert!(serde_json::to_vec(&payload)?.len() <= PRINT_STATE_MAX_BYTES);
        assert_eq!(payload.get("print_error"), Some(&json!("05008051")));
        assert_eq!(
            payload.get("hms_alerts"),
            Some(&json!([{
                "code": "0500-8051-0001-0001",
                "severity": "fatal",
                "message": "Build plate mismatch",
            }]))
        );

        // Absent print_error and empty hms_alerts omit both keys cleanly.
        let clean_telemetry = PrinterTelemetry {
            gcode_state: GcodeState::Idle,
            print_error: NonZeroU64::new(0),
            ..PrinterTelemetry::default()
        };
        let clean = build_print_view_state_payload("h2c-lab", "Bambu H2C", Some(&clean_telemetry));
        assert!(clean.get("print_error").is_none());
        assert!(clean.get("hms_alerts").is_none());

        // Oversized multi-byte UTF-8 HMS alerts + 16 AMS slots stay strictly <= 4_096 B
        // while preserving print_error.
        let verbose_msg = "🔥".repeat(200);
        let heavy = PrinterTelemetry {
            gcode_state: GcodeState::Pause,
            print_error: NonZeroU64::new(0x0500_8051),
            ams_units: (0u8..4)
                .map(|unit_id| AmsUnit {
                    id: unit_id,
                    humidity_level: Some(2),
                    temp_c: Some(25.0),
                    trays: (0u8..4)
                        .map(|tray_id| FilamentTray {
                            id: tray_id,
                            material: Some("PLA-CF".to_owned()),
                            color_rgba: Some("00AE42FF".to_owned()),
                            remain_percent: Some(90),
                            nozzle_temp_min_c: Some(190),
                            nozzle_temp_max_c: Some(230),
                            bed_temp_c: Some(60),
                            tag_uid: None,
                        })
                        .collect(),
                })
                .collect(),
            hms_alerts: (0u64..20)
                .map(|i| HmsAlert {
                    attr: 0x0500_8051,
                    code: 0x0001_0000 + i,
                    severity: HmsSeverity::Serious,
                    message: Some(verbose_msg.clone()),
                })
                .collect(),
            ..PrinterTelemetry::default()
        };
        let bounded = build_print_view_state_payload("h2c-lab", "Bambu H2C", Some(&heavy));
        let bounded_len = serde_json::to_vec(&bounded)?.len();
        assert!(
            bounded_len <= PRINT_STATE_MAX_BYTES,
            "bounded payload {bounded_len} exceeded {PRINT_STATE_MAX_BYTES}"
        );
        assert_eq!(bounded.get("print_error"), Some(&json!("05008051")));
        Ok(())
    }

    #[tokio::test]
    async fn get_status_surfaces_mqtt_parsed_print_error_and_hms_alerts()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::bambu::mqtt::schema::{ReportOutcome, apply_report_patch};
        use crate::core::backend::{CameraFrameStream, ProgressCallback};
        use crate::core::domain::{PrinterCommand, UploadTarget, UploadedProjectFile};
        use crate::core::error::PrintError;
        use async_trait::async_trait;
        use tokio::sync::watch;

        struct TelemetryStubBackend {
            tx: watch::Sender<Option<PrinterTelemetry>>,
        }

        #[async_trait]
        impl PrinterBackend for TelemetryStubBackend {
            async fn connect(&self) -> Result<(), PrintError> {
                Ok(())
            }
            async fn disconnect(&self) -> Result<(), PrintError> {
                Ok(())
            }
            fn telemetry_receiver(&self) -> watch::Receiver<Option<PrinterTelemetry>> {
                self.tx.subscribe()
            }
            async fn send_command(&self, _cmd: PrinterCommand) -> Result<(), PrintError> {
                Ok(())
            }
            async fn upload_3mf(
                &self,
                _file: File,
                _target: UploadTarget,
                _plate_index: u32,
                _on_progress: ProgressCallback,
            ) -> Result<UploadedProjectFile, PrintError> {
                Err(PrintError::NotImplemented("stub".to_owned()))
            }
            async fn start_camera_stream(&self) -> Result<CameraFrameStream, PrintError> {
                Err(PrintError::NotImplemented("stub".to_owned()))
            }
            async fn list_files(&self) -> Result<Vec<String>, PrintError> {
                Ok(Vec::new())
            }
        }

        let report = br#"{
            "print": {
                "command": "push_status",
                "gcode_state": "PAUSE",
                "print_error": 83918929,
                "hms": [{ "attr": 83886080, "code": 131073, "msg": "Build plate localization marker not detected" }]
            }
        }"#;
        let ReportOutcome::TelemetryUpdated(telemetry) = apply_report_patch(None, report)? else {
            return Err("expected TelemetryUpdated".into());
        };
        let (tx, _rx) = watch::channel(Some(*telemetry));

        struct TempDirGuard(PathBuf);
        impl Drop for TempDirGuard {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }

        let dir = TempDirGuard(
            std::env::temp_dir().join(format!("owo-svc-hms-{}", std::process::id())),
        );
        let _ = fs::remove_dir_all(&dir.0);
        let models = ModelLibrary::open(dir.0.clone())?;
        let mut svc = PrintService::new(models);
        svc.register_printer(PrinterEntry {
            id: "h2c-desk".to_owned(),
            name: "Studio H2C".to_owned(),
            model: "bambu-h2c".to_owned(),
            backend: Arc::new(TelemetryStubBackend { tx }),
        });

        let status = svc.handle_call("get_status", &Map::new()).await?;
        assert_eq!(status.get("state"), Some(&json!("paused")));
        assert_eq!(status.get("print_error"), Some(&json!("05008051")));
        assert_eq!(
            status.get("hms_alerts"),
            Some(&json!([{
                "code": "0500-0000-0002-0001",
                "severity": "serious",
                "message": "Build plate localization marker not detected",
            }]))
        );
        Ok(())
    }
}
