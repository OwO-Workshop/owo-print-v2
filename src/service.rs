// SPDX-License-Identifier: Apache-2.0

//! Lean 13-tool `AbilityManifest`, compact `PrintViewState` (`<= 4_096` B JSON) builder,
//! and `PrintService` action dispatcher for `owo-printd`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::core::backend::PrinterBackend;
use crate::core::domain::{
    AmsMapping, AmsSlotRef, LightMode, PrinterCommand, PrinterModel, PrinterTelemetry,
    ProjectFileRequest, SpeedProfile, UploadTarget,
};
use crate::core::safety::TempCaps;
use crate::models::ModelLibrary;
use crate::shm_camera::ShmCameraWriter;
use crate::slicer::{
    SliceRequest, SlicerBackend, TraySource, loaded_trays, match_tray_by_color,
};

/// Canonical `owod` service identifier.
pub const PRINT_SERVICE_ID: &str = "print";

/// Canonical `owod` `StateTable` key for live printer status.
pub const PRINT_STATUS_STATE_KEY: &str = "print.status";

/// Maximum serialized JSON byte size for `print.status` (`4 KiB`, matching `owo-mux`).
pub const PRINT_STATE_MAX_BYTES: usize = 4_096;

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
                    "output_path": { "type": "string" }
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

    // Enforce the <= 4_096 B StateTable cap defensively.
    if serde_json::to_vec(&map).map_or(true, |v| v.len() > PRINT_STATE_MAX_BYTES) {
        map.insert("ams".to_owned(), Value::Array(Vec::new()));
    }
    map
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
            Self::Failed(_) => "INTERNAL_ERROR",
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

/// Core `owo-printd` service handling all 13 `AbilityManifest` actions.
pub struct PrintService {
    printers: BTreeMap<String, PrinterEntry>,
    default_printer_id: Option<String>,
    models: ModelLibrary,
    slicer: Option<Arc<dyn SlicerBackend>>,
    profiles_dir: Option<PathBuf>,
    temp_caps: TempCaps,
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
            temp_caps: TempCaps::for_model(&PrinterModel::H2C),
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
        if let Some(id) = args.get("printer_id").and_then(Value::as_str) {
            return self
                .printers
                .get(id)
                .ok_or_else(|| ServiceError::NotFound(format!("unknown printer_id '{id}'")));
        }
        self.default_printer_id
            .as_deref()
            .and_then(|id| self.printers.get(id))
            .or_else(|| self.printers.values().next())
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

        let matched_tray = if let Some(color) = color_hint {
            let entry = self.resolve_printer(args)?;
            let telemetry = entry
                .backend
                .telemetry_receiver()
                .borrow()
                .clone()
                .ok_or_else(|| {
                    ServiceError::Failed("printer telemetry unavailable for color matching".to_owned())
                })?;
            let trays = loaded_trays(&telemetry, None)
                .map_err(|e| ServiceError::Failed(e.to_string()))?;
            let m = match_tray_by_color(&trays, color, material_hint)
                .map_err(|e| ServiceError::InvalidParams(e.to_string()))?;
            Some(m)
        } else {
            None
        };

        let output_path = args
            .get("output_path")
            .and_then(Value::as_str)
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                let stem = model_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("sliced");
                std::env::temp_dir().join(format!("{stem}.gcode.3mf"))
            });

        let req = SliceRequest::new(vec![model_path], output_path);
        let slice_out = slicer
            .slice(&req)
            .map_err(|e| ServiceError::Failed(e.to_string()))?;

        let mut out = Map::new();
        out.insert(
            "output_path".to_owned(),
            Value::String(slice_out.output_path.display().to_string()),
        );
        out.insert("duration_ms".to_owned(), json!(slice_out.duration_ms));
        if let Some(m) = matched_tray {
            let (ams_id, slot_id) = match m.source {
                TraySource::Ams { ams_id, slot_id } => (ams_id, slot_id),
                TraySource::External => (254, 254),
            };
            out.insert(
                "matched_tray".to_owned(),
                json!({
                    "ams_id": ams_id,
                    "slot_id": slot_id,
                    "material": m.material,
                    "color": m.color,
                    "delta_e": m.delta_e,
                }),
            );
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
        let plate_index = args
            .get("plate_index")
            .and_then(Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or(1);

        let local_path = Path::new(file_arg);
        let remote_file = if local_path.is_file() {
            let file = File::open(local_path).map_err(|e| ServiceError::Failed(e.to_string()))?;
            let filename = local_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("job.gcode.3mf")
                .to_owned();
            let uploaded = entry
                .backend
                .upload_3mf(
                    file,
                    UploadTarget {
                        remote_filename: filename,
                        remote_dir: None,
                    },
                    plate_index,
                    Box::new(|_, _| {}),
                )
                .await
                .map_err(|e| ServiceError::Failed(e.to_string()))?;
            uploaded.project_url
        } else {
            file_arg.to_owned()
        };

        let ams_mapping = match (
            args.get("ams_id").and_then(Value::as_u64),
            args.get("slot_id").and_then(Value::as_u64),
        ) {
            (Some(a), Some(s)) => {
                let ams_id = u8::try_from(a)
                    .map_err(|_| ServiceError::InvalidParams("ams_id out of range".to_owned()))?;
                let slot_id = u8::try_from(s)
                    .map_err(|_| ServiceError::InvalidParams("slot_id out of range".to_owned()))?;
                Some(
                    AmsMapping::from_slot_refs(vec![AmsSlotRef { ams_id, slot_id }])
                        .map_err(|e| ServiceError::InvalidParams(e.to_string()))?,
                )
            }
            _ => None,
        };
        let use_ams = args
            .get("use_ams")
            .and_then(Value::as_bool)
            .unwrap_or(ams_mapping.is_some());

        entry
            .backend
            .send_command(PrinterCommand::StartProjectFile(ProjectFileRequest {
                file: remote_file.clone(),
                plate_index,
                use_ams,
                ams_mapping,
                bed_leveling: true,
                flow_calibration: false,
                vibration_calibration: false,
                layer_inspect: false,
                timelapse: false,
            }))
            .await
            .map_err(|e| ServiceError::Failed(e.to_string()))?;

        let mut out = Map::new();
        out.insert("status".to_owned(), Value::String("started".to_owned()));
        out.insert("printer_id".to_owned(), Value::String(entry.id.clone()));
        out.insert("file".to_owned(), Value::String(remote_file));
        out.insert("plate_index".to_owned(), json!(plate_index));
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
            .map_err(|e| ServiceError::Failed(e.to_string()))?;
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
        let mut applied = Map::new();

        if let Some(nozzle) = args.get("nozzle_c").and_then(Value::as_f64) {
            let target_c = self
                .temp_caps
                .validate_nozzle(nozzle)
                .map_err(|e| ServiceError::InvalidParams(e.to_string()))?;
            let extruder_index = args
                .get("extruder_index")
                .and_then(Value::as_u64)
                .and_then(|v| u8::try_from(v).ok())
                .unwrap_or(0);
            entry
                .backend
                .send_command(PrinterCommand::SetNozzleTemp {
                    extruder_index,
                    target_c,
                })
                .await
                .map_err(|e| ServiceError::Failed(e.to_string()))?;
            applied.insert("nozzle_c".to_owned(), json!(target_c));
        }

        if let Some(bed) = args.get("bed_c").and_then(Value::as_f64) {
            let target_c = self
                .temp_caps
                .validate_bed(bed)
                .map_err(|e| ServiceError::InvalidParams(e.to_string()))?;
            entry
                .backend
                .send_command(PrinterCommand::SetBedTemp { target_c })
                .await
                .map_err(|e| ServiceError::Failed(e.to_string()))?;
            applied.insert("bed_c".to_owned(), json!(target_c));
        }

        if let Some(chamber) = args.get("chamber_c").and_then(Value::as_f64) {
            let target_c = self
                .temp_caps
                .validate_chamber(chamber)
                .map_err(|e| ServiceError::InvalidParams(e.to_string()))?;
            entry
                .backend
                .send_command(PrinterCommand::SetChamberTemp { target_c })
                .await
                .map_err(|e| ServiceError::Failed(e.to_string()))?;
            applied.insert("chamber_c".to_owned(), json!(target_c));
        }

        if applied.is_empty() {
            return Err(ServiceError::InvalidParams(
                "specify at least one of nozzle_c, bed_c, or chamber_c".to_owned(),
            ));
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
            .map_err(|e| ServiceError::Failed(e.to_string()))?;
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
            .map_err(|e| ServiceError::Failed(e.to_string()))?;
        let mut out = Map::new();
        out.insert("printer_id".to_owned(), Value::String(entry.id.clone()));
        out.insert("chamber_light".to_owned(), json!(mode));
        Ok(out)
    }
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
        Ok(())
    }
}
