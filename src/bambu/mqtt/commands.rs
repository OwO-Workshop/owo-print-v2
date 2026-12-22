// SPDX-License-Identifier: Apache-2.0

//! Pure Bambu Lab MQTT command JSON builders and pre-flight safety validators.

use serde_json::{Map, Value, json};

pub use crate::bambu::mqtt::{LIGHT_NODE_CHAMBER, LIGHT_NODE_CHAMBER_2, LIGHT_NODE_WORK};
use crate::core::{
    AMS_SLOTS_PER_UNIT, AmsMapping, AmsSlotRef, EXTERNAL_SPOOL_TRAY_ID, GcodeState,
    LEGACY_UNUSED_AMS_INDEX, LightMode, PrintError, PrinterCommand, PrinterModel, PrinterTelemetry,
    ProjectFileRequest, UNUSED_AMS_SLOT_REF,
};

const LED_DEFAULT_ON_TIME_MS: u32 = 500;
const LED_DEFAULT_OFF_TIME_MS: u32 = 500;
const LED_DEFAULT_LOOP_TIMES: u32 = 1;
const LED_DEFAULT_INTERVAL_TIME_MS: u32 = 1000;
const PROJECT_FILE_LOCAL_ID: &str = "0";
const PROJECT_FILE_LOCAL_MD5: &str = "";
const MAX_LEGACY_AMS_ID: i32 = 62;
const MAX_LEGACY_FLAT_INDEX: i32 =
    MAX_LEGACY_AMS_ID * (AMS_SLOTS_PER_UNIT as i32) + (AMS_SLOTS_PER_UNIT as i32 - 1);

/// Validates an `AmsMapping` pre-flight before publishing a `project_file` command.
pub fn validate_ams_mapping_preflight(
    mapping: &AmsMapping,
    current_telemetry: Option<&PrinterTelemetry>,
) -> Result<(), PrintError> {
    if let Some(telemetry) = current_telemetry {
        return mapping.validate(&telemetry.ams_units, telemetry.vt_tray.is_some());
    }

    for (idx, &entry) in mapping.ams_mapping.iter().enumerate() {
        if entry == LEGACY_UNUSED_AMS_INDEX || entry == i32::from(EXTERNAL_SPOOL_TRAY_ID) {
            continue;
        }
        if entry < LEGACY_UNUSED_AMS_INDEX {
            return Err(PrintError::InvalidAmsMapping(format!(
                "ams_mapping[{idx}] has invalid negative index {entry}"
            )));
        }
        if entry > MAX_LEGACY_FLAT_INDEX {
            return Err(PrintError::InvalidAmsMapping(format!(
                "ams_mapping[{idx}] index {entry} exceeds maximum legacy flat index {MAX_LEGACY_FLAT_INDEX}"
            )));
        }
    }

    for (idx, &slot_ref) in mapping.ams_mapping2.iter().enumerate() {
        if slot_ref.is_unused() || slot_ref.is_external_spool() {
            continue;
        }
        if slot_ref.ams_id == EXTERNAL_SPOOL_TRAY_ID
            || slot_ref.slot_id == EXTERNAL_SPOOL_TRAY_ID
            || slot_ref.ams_id == UNUSED_AMS_SLOT_REF.ams_id
            || slot_ref.slot_id == UNUSED_AMS_SLOT_REF.slot_id
        {
            return Err(PrintError::InvalidAmsMapping(format!(
                "ams_mapping2[{idx}] has malformed sentinel pair (ams_id={}, slot_id={})",
                slot_ref.ams_id, slot_ref.slot_id
            )));
        }
    }

    if !mapping.ams_mapping.is_empty() && !mapping.ams_mapping2.is_empty() {
        if mapping.ams_mapping.len() != mapping.ams_mapping2.len() {
            return Err(PrintError::InvalidAmsMapping(format!(
                "ams_mapping length ({}) does not match ams_mapping2 length ({})",
                mapping.ams_mapping.len(),
                mapping.ams_mapping2.len()
            )));
        }
        for (idx, (&legacy, &v2)) in mapping
            .ams_mapping
            .iter()
            .zip(mapping.ams_mapping2.iter())
            .enumerate()
        {
            if v2.to_legacy_index() != Some(legacy) {
                return Err(PrintError::InvalidAmsMapping(format!(
                    "ams_mapping[{idx}]={legacy} disagrees with ams_mapping2[{idx}]=(ams_id={}, slot_id={})",
                    v2.ams_id, v2.slot_id
                )));
            }
        }
    }

    Ok(())
}

/// Builds the exact Bambu Lab MQTT JSON payload for a typed `PrinterCommand`.
pub fn build_command_json(
    cmd: &PrinterCommand,
    sequence_id: u64,
    model: &PrinterModel,
    current_telemetry: Option<&PrinterTelemetry>,
) -> Result<Value, PrintError> {
    let seq = sequence_id.to_string();
    match cmd {
        PrinterCommand::PushAll => Ok(json!({
            "pushing": {
                "command": "pushall",
                "sequence_id": seq
            }
        })),
        PrinterCommand::StartProjectFile(req) => {
            build_project_file_json(req, &seq, model, current_telemetry)
        }
        PrinterCommand::Pause => Ok(json!({
            "print": {
                "command": "pause",
                "sequence_id": seq
            }
        })),
        PrinterCommand::Resume => Ok(json!({
            "print": {
                "command": "resume",
                "sequence_id": seq
            }
        })),
        PrinterCommand::Stop => Ok(json!({
            "print": {
                "command": "stop",
                "sequence_id": seq
            }
        })),
        PrinterCommand::SetSpeedProfile(profile) => Ok(json!({
            "print": {
                "command": "print_speed",
                "sequence_id": seq,
                "param": profile.as_bambu_level().to_string()
            }
        })),
        PrinterCommand::SetLight { node, mode } => build_ledctrl_json(node, mode, &seq),
        PrinterCommand::SetBedTemp { target_c } => {
            Ok(gcode_line_json(&seq, format!("M140 S{target_c}\n")))
        }
        PrinterCommand::SetNozzleTemp {
            extruder_index,
            target_c,
        } => Ok(gcode_line_json(
            &seq,
            format!("M104 T{extruder_index} S{target_c}\n"),
        )),
        PrinterCommand::SetChamberTemp { target_c } => {
            Ok(gcode_line_json(&seq, format!("M141 S{target_c}\n")))
        }
        PrinterCommand::SendGcodeLine {
            gcode,
            allow_while_running,
        } => build_gcode_line_json(gcode, *allow_while_running, &seq, current_telemetry),
    }
}

/// Builds and serializes a Bambu Lab MQTT command into UTF-8 JSON bytes.
pub fn build_command_bytes(
    cmd: &PrinterCommand,
    sequence_id: u64,
    model: &PrinterModel,
    current_telemetry: Option<&PrinterTelemetry>,
) -> Result<Vec<u8>, PrintError> {
    let value = build_command_json(cmd, sequence_id, model, current_telemetry)?;
    serde_json::to_vec(&value).map_err(|err| {
        PrintError::ProtocolError(format!("failed to serialize MQTT command: {err}"))
    })
}

fn build_project_file_json(
    req: &ProjectFileRequest,
    seq: &str,
    model: &PrinterModel,
    current_telemetry: Option<&PrinterTelemetry>,
) -> Result<Value, PrintError> {
    validate_project_file_path(&req.file)?;
    if req.plate_index == 0 {
        return Err(PrintError::ProtocolError(
            "project_file plate_index must be 1-based (>= 1)".to_owned(),
        ));
    }

    if let Some(ref mapping) = req.ams_mapping {
        validate_ams_mapping_preflight(mapping, current_telemetry)?;
    }

    let url = format_project_url(&req.file);
    let file_name = extract_subtask_name(&req.file)?;

    let mut print_obj = Map::new();
    print_obj.insert("sequence_id".to_owned(), Value::String(seq.to_owned()));
    print_obj.insert(
        "command".to_owned(),
        Value::String("project_file".to_owned()),
    );
    print_obj.insert("file".to_owned(), Value::String(file_name.clone()));
    print_obj.insert("url".to_owned(), Value::String(url));
    print_obj.insert(
        "param".to_owned(),
        Value::String(format!("Metadata/plate_{}.gcode", req.plate_index)),
    );
    print_obj.insert(
        "profile_id".to_owned(),
        Value::String(PROJECT_FILE_LOCAL_ID.to_owned()),
    );
    print_obj.insert(
        "project_id".to_owned(),
        Value::String(PROJECT_FILE_LOCAL_ID.to_owned()),
    );
    print_obj.insert(
        "subtask_id".to_owned(),
        Value::String(PROJECT_FILE_LOCAL_ID.to_owned()),
    );
    print_obj.insert(
        "task_id".to_owned(),
        Value::String(PROJECT_FILE_LOCAL_ID.to_owned()),
    );
    print_obj.insert("subtask_name".to_owned(), Value::String(file_name));
    print_obj.insert(
        "md5".to_owned(),
        Value::String(PROJECT_FILE_LOCAL_MD5.to_owned()),
    );
    print_obj.insert("use_ams".to_owned(), Value::Bool(req.use_ams));

    if let Some(ref mapping) = req.ams_mapping {
        if !mapping.ams_mapping.is_empty() {
            print_obj.insert("ams_mapping".to_owned(), json!(mapping.ams_mapping));
        }

        let mapping2 = resolve_ams_mapping2(mapping, model)?;
        if !mapping2.is_empty() {
            print_obj.insert("ams_mapping2".to_owned(), json!(mapping2));
        }
    }

    print_obj.insert("bed_levelling".to_owned(), Value::Bool(req.bed_leveling));
    print_obj.insert("flow_cali".to_owned(), Value::Bool(req.flow_calibration));
    print_obj.insert(
        "vibration_cali".to_owned(),
        Value::Bool(req.vibration_calibration),
    );
    print_obj.insert("layer_inspect".to_owned(), Value::Bool(req.layer_inspect));
    print_obj.insert("timelapse".to_owned(), Value::Bool(req.timelapse));
    print_obj.insert("bed_type".to_owned(), Value::String("auto".to_owned()));

    Ok(Value::Object(Map::from_iter([(
        "print".to_owned(),
        Value::Object(print_obj),
    )])))
}

fn resolve_ams_mapping2(
    mapping: &AmsMapping,
    model: &PrinterModel,
) -> Result<Vec<AmsSlotRef>, PrintError> {
    if !mapping.ams_mapping2.is_empty() {
        return Ok(mapping.ams_mapping2.clone());
    }

    if !matches!(model, PrinterModel::H2C | PrinterModel::H2D) || mapping.ams_mapping.is_empty() {
        return Ok(Vec::new());
    }

    let slots_per_unit = i32::from(AMS_SLOTS_PER_UNIT);
    mapping
        .ams_mapping
        .iter()
        .copied()
        .enumerate()
        .map(|(idx, legacy)| {
            if legacy == LEGACY_UNUSED_AMS_INDEX {
                Ok(UNUSED_AMS_SLOT_REF)
            } else if legacy == i32::from(EXTERNAL_SPOOL_TRAY_ID) {
                Ok(AmsSlotRef::external_spool())
            } else if (0..=MAX_LEGACY_FLAT_INDEX).contains(&legacy) {
                let ams_id = u8::try_from(legacy / slots_per_unit).map_err(|_| {
                    PrintError::InvalidAmsMapping(format!(
                        "ams_mapping[{idx}]={legacy} overflows ams_id"
                    ))
                })?;
                let slot_id = u8::try_from(legacy % slots_per_unit).map_err(|_| {
                    PrintError::InvalidAmsMapping(format!(
                        "ams_mapping[{idx}]={legacy} overflows slot_id"
                    ))
                })?;
                Ok(AmsSlotRef { ams_id, slot_id })
            } else {
                Err(PrintError::InvalidAmsMapping(format!(
                    "ams_mapping[{idx}]={legacy} cannot be converted to ams_mapping2"
                )))
            }
        })
        .collect()
}

fn validate_project_file_path(file: &str) -> Result<(), PrintError> {
    if file.is_empty() || file.trim() != file {
        return Err(PrintError::ProtocolError(
            "project_file path must not be empty or contain surrounding whitespace".to_owned(),
        ));
    }
    if file.bytes().any(|b| b.is_ascii_control()) {
        return Err(PrintError::ProtocolError(
            "project_file path must not contain NUL or control characters".to_owned(),
        ));
    }
    if file.contains('\\') {
        return Err(PrintError::ProtocolError(
            "project_file path must use forward slashes only".to_owned(),
        ));
    }
    if file.starts_with("//") {
        return Err(PrintError::ProtocolError(
            "project_file path must not begin with a network authority ('//')".to_owned(),
        ));
    }
    if file.contains("://") && !(file.starts_with("ftp:///") || file.starts_with("file:///")) {
        return Err(PrintError::ProtocolError(
            "project_file URL must use hostless local 'ftp:///' or 'file:///' scheme only"
                .to_owned(),
        ));
    }
    let path_part = file
        .strip_prefix("ftp:///")
        .or_else(|| file.strip_prefix("file:///"))
        .unwrap_or(file);
    if path_part.starts_with('/') && file.contains("://") {
        return Err(PrintError::ProtocolError(
            "project_file URL must not contain redundant leading slashes".to_owned(),
        ));
    }
    if path_part.split('/').any(|segment| segment == "..") {
        return Err(PrintError::ProtocolError(
            "project_file path must not contain parent directory traversal ('..')".to_owned(),
        ));
    }
    Ok(())
}

fn format_project_url(file: &str) -> String {
    if file.starts_with("ftp:///") || file.starts_with("file:///") {
        file.to_owned()
    } else if let Some(stripped) = file.strip_prefix('/') {
        format!("ftp:///{stripped}")
    } else {
        format!("ftp:///{file}")
    }
}

fn extract_subtask_name(file: &str) -> Result<String, PrintError> {
    let stripped = file
        .strip_prefix("ftp:///")
        .or_else(|| file.strip_prefix("file:///"))
        .unwrap_or(file);
    let name = stripped.rsplit('/').next().unwrap_or(stripped).trim();
    if name.is_empty() {
        return Err(PrintError::ProtocolError(
            "project_file path must end with a non-empty filename".to_owned(),
        ));
    }
    Ok(name.to_owned())
}

fn build_ledctrl_json(node: &str, mode: &LightMode, seq: &str) -> Result<Value, PrintError> {
    if !matches!(
        node,
        LIGHT_NODE_CHAMBER | LIGHT_NODE_CHAMBER_2 | LIGHT_NODE_WORK
    ) {
        return Err(PrintError::ProtocolError(format!(
            "unsupported Bambu light node '{node}' (expected {LIGHT_NODE_CHAMBER}, {LIGHT_NODE_CHAMBER_2}, or {LIGHT_NODE_WORK})"
        )));
    }

    let mode_str = match mode {
        LightMode::Off => "off",
        LightMode::On => "on",
        LightMode::Flashing => "flashing",
        LightMode::Unknown(raw) => {
            return Err(PrintError::ProtocolError(format!(
                "unsupported Bambu light mode '{raw}' (expected off, on, or flashing)"
            )));
        }
    };

    Ok(json!({
        "system": {
            "sequence_id": seq,
            "command": "ledctrl",
            "led_node": node,
            "led_mode": mode_str,
            "led_on_time": LED_DEFAULT_ON_TIME_MS,
            "led_off_time": LED_DEFAULT_OFF_TIME_MS,
            "loop_times": LED_DEFAULT_LOOP_TIMES,
            "interval_time": LED_DEFAULT_INTERVAL_TIME_MS
        }
    }))
}

fn build_gcode_line_json(
    gcode: &str,
    allow_while_running: bool,
    seq: &str,
    current_telemetry: Option<&PrinterTelemetry>,
) -> Result<Value, PrintError> {
    if gcode.bytes().any(|b| b == 0) {
        return Err(PrintError::ProtocolError(
            "gcode_line payload must not contain embedded NUL bytes".to_owned(),
        ));
    }

    if gcode.trim().is_empty() {
        return Err(PrintError::ProtocolError(
            "gcode_line payload must not be empty".to_owned(),
        ));
    }

    if !allow_while_running {
        match current_telemetry.map(|t| &t.gcode_state) {
            None => {
                return Err(PrintError::ProtocolError(
                    "gcode_line blocked before initial printer telemetry is received unless allow_while_running is explicitly set"
                        .to_owned(),
                ));
            }
            Some(GcodeState::Running | GcodeState::Prepare | GcodeState::Unknown(_)) => {
                return Err(PrintError::ProtocolError(
                    "gcode_line blocked while printer is Running, Preparing, or in an Unknown state unless allow_while_running is explicitly set"
                        .to_owned(),
                ));
            }
            Some(
                GcodeState::Idle | GcodeState::Pause | GcodeState::Finish | GcodeState::Failed,
            ) => {}
        }
    }

    let normalized = if gcode.ends_with('\n') {
        gcode.to_owned()
    } else {
        format!("{gcode}\n")
    };

    Ok(gcode_line_json(seq, normalized))
}

fn gcode_line_json(seq: &str, param: String) -> Value {
    json!({
        "print": {
            "command": "gcode_line",
            "sequence_id": seq,
            "param": param
        }
    })
}
