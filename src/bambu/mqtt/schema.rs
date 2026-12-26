// SPDX-License-Identifier: Apache-2.0

//! Pure Bambu Lab MQTT report parser, sparse delta merger, and ACS rejection detector.

use std::num::NonZeroU64;
use std::str::FromStr;

use serde_json::{Map, Value};

use crate::bambu::mqtt::{
    HMS_ACS_COMMAND_VERIFICATION_ATTR, HMS_ACS_COMMAND_VERIFICATION_CODE, LIGHT_NODE_CHAMBER,
    LIGHT_NODE_CHAMBER_2, LIGHT_NODE_WORK,
};
use crate::core::{
    AmsUnit, EXTERNAL_SPOOL_TRAY_ID, FilamentTray, GcodeState, HmsAlert, HmsSeverity, LightMode,
    NozzleState, PrintError, PrinterTelemetry, SpeedProfile, VortekHolderPosition,
    VortekHolderState, VortekRackState, VortekSlot, hms_indicates_filament_runout,
    hms_indicates_spaghetti,
};

pub const MAX_REPORT_PAYLOAD_BYTES: usize = 1024 * 1024;
const MAX_PERCENT: u32 = 100;
const BAMBU_FAN_SPEED_MAX_STEP: u32 = 15;
const PACKED_TEMP_THRESHOLD: f64 = 65_536.0;
const HMS_ACS_CODE_TEXT: &str = "0500-0500-0001-0007";
const HMS_SEVERITY_FATAL: u64 = 1;
const HMS_SEVERITY_SERIOUS: u64 = 2;
const HMS_SEVERITY_COMMON: u64 = 3;
const HMS_SEVERITY_INFO: u64 = 4;
const EXTRUDER_STATE_NIBBLE_MASK: u64 = 0x0F;
const EXTRUDER_STATE_ACTIVE_SHIFT: u32 = 4;

const DEVELOPER_MODE_REQUIRED_MSG: &str = "printer rejected LAN MQTT command (ACS / HMS 0500-0500-0001-0007): enable both LAN Only Mode and Developer Mode on the printer touchscreen (Settings -> Network -> LAN Only Mode -> Developer Mode)";

#[derive(Debug, Clone, PartialEq)]
pub enum ReportOutcome {
    TelemetryUpdated(Box<PrinterTelemetry>),
    CommandAck {
        command: Option<String>,
        sequence_id: Option<String>,
        result: String,
        reason: Option<String>,
    },
    Ignored,
}

impl ReportOutcome {
    /// Returns `true` when this outcome is a `CommandAck` whose `result` is not a success status.
    #[must_use]
    pub fn is_failed_ack(&self) -> bool {
        matches!(self, Self::CommandAck { result, .. } if !is_ack_success(result))
    }
}

/// Returns `true` when a Bambu MQTT command ACK `result` indicates success (`"SUCCESS"` / `"OK"`).
#[must_use]
pub fn is_ack_success(result: &str) -> bool {
    let trimmed = result.trim();
    trimmed.eq_ignore_ascii_case("success") || trimmed.eq_ignore_ascii_case("ok")
}

#[must_use]
pub fn format_hms_code(attr: u64, code: u64) -> String {
    format!(
        "{:04X}-{:04X}-{:04X}-{:04X}",
        (attr >> 16) & 0xFFFF,
        attr & 0xFFFF,
        (code >> 16) & 0xFFFF,
        code & 0xFFFF
    )
}

pub fn apply_report_patch(
    prev: Option<&PrinterTelemetry>,
    payload: &[u8],
) -> Result<ReportOutcome, PrintError> {
    if payload.len() > MAX_REPORT_PAYLOAD_BYTES {
        return Err(PrintError::ProtocolError(format!(
            "MQTT report payload exceeds maximum size of {MAX_REPORT_PAYLOAD_BYTES} bytes (got {})",
            payload.len()
        )));
    }

    let root: Value = serde_json::from_slice(payload)
        .map_err(|err| PrintError::ProtocolError(format!("invalid MQTT report JSON: {err}")))?;
    let Some(root_obj) = root.as_object() else {
        return Err(PrintError::ProtocolError(
            "MQTT report root JSON value must be an object".to_owned(),
        ));
    };

    for section_key in ["print", "system", "pushing", "info"] {
        if let Some(section) = root_obj.get(section_key).and_then(Value::as_object) {
            check_acs_rejection(section)?;
        }
    }

    if let Some(print_obj) = root_obj.get("print").and_then(Value::as_object) {
        let is_push_status = print_obj
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|cmd| cmd.eq_ignore_ascii_case("push_status"));

        if !is_push_status
            && print_obj.contains_key("result")
            && let Some(ack) = parse_command_ack(print_obj)
        {
            return Ok(ack);
        }

        if is_push_status || has_telemetry_keys(print_obj) {
            let mut next = prev.cloned().unwrap_or_default();
            merge_print_telemetry(&mut next, print_obj);
            return Ok(ReportOutcome::TelemetryUpdated(Box::new(next)));
        }

        if let Some(ack) = parse_command_ack(print_obj) {
            return Ok(ack);
        }
    }

    for section_key in ["system", "pushing", "info"] {
        if let Some(section) = root_obj.get(section_key).and_then(Value::as_object)
            && let Some(ack) = parse_command_ack(section)
        {
            return Ok(ack);
        }
    }

    Ok(ReportOutcome::Ignored)
}

fn check_acs_rejection(section: &Map<String, Value>) -> Result<(), PrintError> {
    if let Some(result_str) = section.get("result").and_then(Value::as_str)
        && (result_str.eq_ignore_ascii_case("failed") || result_str.eq_ignore_ascii_case("fail"))
    {
        for reason_key in ["reason", "err_msg", "message", "msg"] {
            if let Some(text) = section.get(reason_key).and_then(Value::as_str)
                && is_acs_rejection_text(text)
            {
                return Err(PrintError::DeveloperModeRequired(
                    DEVELOPER_MODE_REQUIRED_MSG.to_owned(),
                ));
            }
        }
    }

    if let Some(hms_entries) = section.get("hms").and_then(Value::as_array) {
        for entry in hms_entries {
            if let Some(obj) = entry.as_object() {
                let attr = obj.get("attr").and_then(parse_uint::<u64>);
                let code = obj.get("code").and_then(parse_uint::<u64>);
                if attr == Some(HMS_ACS_COMMAND_VERIFICATION_ATTR)
                    && code == Some(HMS_ACS_COMMAND_VERIFICATION_CODE)
                {
                    return Err(PrintError::DeveloperModeRequired(
                        DEVELOPER_MODE_REQUIRED_MSG.to_owned(),
                    ));
                }
                if let Some(code_str) = obj.get("code_str").and_then(Value::as_str)
                    && code_str.eq_ignore_ascii_case(HMS_ACS_CODE_TEXT)
                {
                    return Err(PrintError::DeveloperModeRequired(
                        DEVELOPER_MODE_REQUIRED_MSG.to_owned(),
                    ));
                }
            } else if let Some(raw_str) = entry.as_str()
                && raw_str.eq_ignore_ascii_case(HMS_ACS_CODE_TEXT)
            {
                return Err(PrintError::DeveloperModeRequired(
                    DEVELOPER_MODE_REQUIRED_MSG.to_owned(),
                ));
            }
        }
    }

    Ok(())
}

fn is_acs_rejection_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("command verification failed")
        || lower.contains("verify failed")
        || lower.contains("developer mode")
        || lower.contains(HMS_ACS_CODE_TEXT)
}

fn parse_command_ack(section: &Map<String, Value>) -> Option<ReportOutcome> {
    let result = section.get("result").and_then(Value::as_str)?;
    let command = section
        .get("command")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let sequence_id = section.get("sequence_id").and_then(parse_string_or_num);
    let reason = ["reason", "err_msg", "message", "msg"]
        .iter()
        .find_map(|key| section.get(*key).and_then(parse_string_or_num))
        .or_else(|| {
            ["err_code", "return_code"].iter().find_map(|key| {
                section
                    .get(*key)
                    .and_then(parse_string_or_num)
                    .map(|code| format!("{key}={code}"))
            })
        });

    Some(ReportOutcome::CommandAck {
        command,
        sequence_id,
        result: result.to_owned(),
        reason,
    })
}

fn has_telemetry_keys(print_obj: &Map<String, Value>) -> bool {
    const TELEMETRY_KEYS: &[&str] = &[
        "gcode_state",
        "mc_percent",
        "mc_remaining_time",
        "layer_num",
        "total_layer_num",
        "subtask_name",
        "gcode_file",
        "bed_temper",
        "bed_target_temper",
        "chamber_temper",
        "chamber_target_temper",
        "active_extruder",
        "nozzle_temper",
        "nozzle_target_temper",
        "nozzle_type",
        "nozzle_diameter",
        "nozzles",
        "vortek",
        "device",
        "ams",
        "vt_tray",
        "lights_report",
        "spd_lvl",
        "cooling_fan_speed",
        "big_fan1_speed",
        "big_fan2_speed",
        "hms",
        "print_error",
        "filament_runout",
        "spaghetti_detected",
        "wifi_signal",
    ];

    TELEMETRY_KEYS
        .iter()
        .any(|key| print_obj.contains_key(*key))
}

fn merge_print_telemetry(state: &mut PrinterTelemetry, print: &Map<String, Value>) {
    if let Some(seq) = print.get("sequence_id").and_then(parse_string_or_num) {
        state.sequence_id = Some(seq);
    }
    if let Some(raw_state) = print.get("gcode_state").and_then(Value::as_str)
        && !raw_state.trim().is_empty()
    {
        state.gcode_state = GcodeState::from_bambu_str(raw_state);
    }
    if let Some(pct) = print.get("mc_percent").and_then(parse_uint::<u8>) {
        state.print_percent = Some(pct.min(MAX_PERCENT as u8));
    }
    if let Some(rem) = print.get("mc_remaining_time").and_then(parse_uint::<u32>) {
        state.remaining_minutes = Some(rem);
    }
    if let Some(layer) = print.get("layer_num").and_then(parse_uint::<u32>) {
        state.layer_num = Some(layer);
    }
    if let Some(total) = print.get("total_layer_num").and_then(parse_uint::<u32>) {
        state.total_layer_num = Some(total);
    }
    if let Some(val) = print.get("subtask_name") {
        state.subtask_name = parse_non_empty_string(val);
    }
    if let Some(val) = print.get("gcode_file") {
        state.gcode_file = parse_non_empty_string(val);
    }
    if let Some(bed) = print.get("bed_temper").and_then(parse_f32) {
        state.bed_temp_c = Some(bed);
    }
    if let Some(bed_target) = print.get("bed_target_temper").and_then(parse_f32) {
        state.bed_target_temp_c = Some(bed_target);
    }
    if let Some(chamber) = print.get("chamber_temper").and_then(parse_f32) {
        state.chamber_temp_c = Some(chamber);
    }
    if let Some(chamber_target) = print.get("chamber_target_temper").and_then(parse_f32) {
        state.chamber_target_temp_c = Some(chamber_target);
    }
    if let Some(spd) = print
        .get("spd_lvl")
        .and_then(parse_uint::<u8>)
        .and_then(SpeedProfile::from_bambu_level)
    {
        state.speed_profile = Some(spd);
    }
    if let Some(fan) = print.get("cooling_fan_speed").and_then(parse_fan_percent) {
        state.cooling_fan_percent = Some(fan);
    }
    if let Some(fan) = print.get("big_fan1_speed").and_then(parse_fan_percent) {
        state.aux_fan_percent = Some(fan);
    }
    if let Some(fan) = print.get("big_fan2_speed").and_then(parse_fan_percent) {
        state.chamber_fan_percent = Some(fan);
    }
    if let Some(wifi) = print.get("wifi_signal").and_then(parse_wifi_dbm) {
        state.wifi_signal_dbm = Some(wifi);
    }

    let mut explicit_active_extruder = print.get("active_extruder").and_then(parse_uint::<u8>);
    if explicit_active_extruder.is_none()
        && let Some(extruder) = print
            .get("device")
            .and_then(Value::as_object)
            .and_then(|d| d.get("extruder"))
            .and_then(Value::as_object)
    {
        explicit_active_extruder = extruder
            .get("active_extruder")
            .and_then(parse_uint::<u8>)
            .or_else(|| {
                extruder
                    .get("state")
                    .and_then(parse_uint::<u64>)
                    .and_then(decode_extruder_state_active)
            });
    }
    if let Some(active) = explicit_active_extruder {
        state.active_extruder = Some(active);
    }

    merge_legacy_nozzle_fields(state, print);

    if let Some(device) = print.get("device").and_then(Value::as_object) {
        merge_device_section(state, device, explicit_active_extruder.is_some());
    }

    if let Some(nozzles_arr) = print.get("nozzles").and_then(Value::as_array) {
        for entry in nozzles_arr {
            if let Some(obj) = entry.as_object() {
                merge_structured_nozzle(state, obj, false, explicit_active_extruder.is_some());
            }
        }
    }

    sync_active_nozzle_flags(state);

    if let Some(vortek_obj) = print.get("vortek").and_then(Value::as_object) {
        merge_vortek_section(state, vortek_obj);
    }

    if let Some(lights_arr) = print.get("lights_report").and_then(Value::as_array) {
        merge_lights_report(state, lights_arr);
    }

    if let Some(ams_units_arr) = print
        .get("ams")
        .and_then(Value::as_object)
        .and_then(|ams| ams.get("ams"))
        .and_then(Value::as_array)
    {
        merge_ams_units(state, ams_units_arr);
    }

    if let Some(vt_obj) = print.get("vt_tray").and_then(Value::as_object) {
        let tray = state
            .vt_tray
            .get_or_insert_with(|| empty_tray(EXTERNAL_SPOOL_TRAY_ID));
        merge_tray_in_place(tray, vt_obj);
    }

    if let Some(err_val) = print.get("print_error")
        && let Some(parsed) = parse_print_error_code(err_val)
    {
        state.print_error = parsed;
    }

    let prev_hms_runout = hms_indicates_filament_runout(&state.hms_alerts);
    let prev_hms_spaghetti = hms_indicates_spaghetti(&state.hms_alerts);
    let explicit_runout = print.get("filament_runout").and_then(Value::as_bool);
    if let Some(runout) = explicit_runout {
        state.filament_runout = runout;
    }
    let explicit_spaghetti = print.get("spaghetti_detected").and_then(Value::as_bool);
    if let Some(spaghetti) = explicit_spaghetti {
        state.spaghetti_detected = spaghetti;
    }
    if let Some(hms_arr) = print.get("hms").and_then(Value::as_array) {
        state.hms_alerts = hms_arr
            .iter()
            .filter_map(Value::as_object)
            .filter_map(parse_hms_alert)
            .collect();
        let next_hms_runout = hms_indicates_filament_runout(&state.hms_alerts);
        let next_hms_spaghetti = hms_indicates_spaghetti(&state.hms_alerts);
        if explicit_runout.is_none() {
            if next_hms_runout {
                state.filament_runout = true;
            } else if prev_hms_runout {
                state.filament_runout = false;
            }
        }
        if explicit_spaghetti.is_none() {
            if next_hms_spaghetti {
                state.spaghetti_detected = true;
            } else if prev_hms_spaghetti {
                state.spaghetti_detected = false;
            }
        }
    }
}

/// Decodes H2D/H2C `device.extruder.state` bitmask: bits 0..=3 hold `total_extder_count`
/// and bits 4..=7 hold `current_extder_id`.
fn decode_extruder_state_active(state_bits: u64) -> Option<u8> {
    let total_count = (state_bits & EXTRUDER_STATE_NIBBLE_MASK) as u8;
    let current_id =
        ((state_bits >> EXTRUDER_STATE_ACTIVE_SHIFT) & EXTRUDER_STATE_NIBBLE_MASK) as u8;
    if total_count > 0 && current_id < total_count {
        Some(current_id)
    } else {
        None
    }
}

fn merge_device_section(
    state: &mut PrinterTelemetry,
    device: &Map<String, Value>,
    has_explicit_active: bool,
) {
    if let Some(ctc_info) = device
        .get("ctc")
        .and_then(Value::as_object)
        .and_then(|ctc| ctc.get("info"))
        .and_then(Value::as_object)
        && let Some(temp_val) = ctc_info.get("temp")
        && let Some((current, target)) = parse_bambu_temp_pair(
            temp_val,
            ctc_info.get("target_temp").and_then(parse_f32),
            true,
        )
    {
        state.chamber_temp_c = Some(current);
        if let Some(t) = target {
            state.chamber_target_temp_c = Some(t);
        }
    }

    if let Some(extruder) = device.get("extruder").and_then(Value::as_object)
        && let Some(info_arr) = extruder.get("info").and_then(Value::as_array)
    {
        for entry in info_arr {
            if let Some(obj) = entry.as_object() {
                merge_structured_nozzle(state, obj, true, has_explicit_active);
            }
        }
    }

    if let Some(nozzle_info) = device
        .get("nozzle")
        .and_then(Value::as_object)
        .and_then(|n| n.get("info"))
        .and_then(Value::as_array)
    {
        for entry in nozzle_info {
            if let Some(obj) = entry.as_object() {
                merge_structured_nozzle(state, obj, true, has_explicit_active);
            }
        }
    }

    for vortek_key in ["vortek", "hotend_rack"] {
        if let Some(vortek_obj) = device.get(vortek_key).and_then(Value::as_object) {
            merge_vortek_section(state, vortek_obj);
        }
    }
}

fn merge_structured_nozzle(
    state: &mut PrinterTelemetry,
    obj: &Map<String, Value>,
    integer_temp_is_packed: bool,
    has_explicit_active: bool,
) {
    let Some(index) = obj
        .get("index")
        .or_else(|| obj.get("id"))
        .and_then(parse_uint::<u8>)
    else {
        return;
    };

    let explicit_target = obj
        .get("target_temp_c")
        .or_else(|| obj.get("target_temp"))
        .or_else(|| obj.get("target_temper"))
        .and_then(parse_f32);

    let temp_val = obj
        .get("temp_c")
        .or_else(|| obj.get("temp"))
        .or_else(|| obj.get("temper"));

    let nozzle_is_active = obj.get("is_active").and_then(Value::as_bool);
    if !has_explicit_active && nozzle_is_active == Some(true) {
        state.active_extruder = Some(index);
    }

    let nozzle = upsert_nozzle(state, index);

    if let Some(val) = temp_val
        && let Some((current, target)) =
            parse_bambu_temp_pair(val, explicit_target, integer_temp_is_packed)
    {
        nozzle.temp_c = current;
        if let Some(t) = target {
            nozzle.target_temp_c = t;
        }
    } else if let Some(t) = explicit_target {
        nozzle.target_temp_c = t;
    }

    if let Some(nozzle_type) = obj
        .get("nozzle_type")
        .or_else(|| obj.get("type"))
        .and_then(Value::as_str)
        && !nozzle_type.trim().is_empty()
    {
        nozzle.nozzle_type = nozzle_type.to_owned();
    }

    if let Some(diameter) = obj
        .get("nozzle_diameter_mm")
        .or_else(|| obj.get("nozzle_diameter"))
        .or_else(|| obj.get("diameter"))
        .and_then(parse_f32)
    {
        nozzle.nozzle_diameter_mm = diameter;
    }

    if let Some(is_active) = nozzle_is_active {
        nozzle.is_active = is_active;
    }
}

fn merge_legacy_nozzle_fields(state: &mut PrinterTelemetry, print: &Map<String, Value>) {
    let temp = print.get("nozzle_temper").and_then(parse_f32);
    let target = print.get("nozzle_target_temper").and_then(parse_f32);
    let nozzle_type = print
        .get("nozzle_type")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty());
    let diameter = print.get("nozzle_diameter").and_then(parse_f32);

    if temp.is_none() && target.is_none() && nozzle_type.is_none() && diameter.is_none() {
        return;
    }

    let target_index = state.active_extruder.unwrap_or(0);
    let nozzle = upsert_nozzle(state, target_index);
    if let Some(t) = temp {
        nozzle.temp_c = t;
    }
    if let Some(t) = target {
        nozzle.target_temp_c = t;
    }
    if let Some(ty) = nozzle_type {
        nozzle.nozzle_type = ty.to_owned();
    }
    if let Some(d) = diameter {
        nozzle.nozzle_diameter_mm = d;
    }
}

fn upsert_nozzle(state: &mut PrinterTelemetry, index: u8) -> &mut NozzleState {
    if let Some(pos) = state.nozzles.iter().position(|n| n.index == index) {
        return &mut state.nozzles[pos];
    }

    let insert_at = state.nozzles.partition_point(|n| n.index < index);
    state.nozzles.insert(
        insert_at,
        NozzleState {
            index,
            temp_c: 0.0,
            target_temp_c: 0.0,
            nozzle_type: String::new(),
            nozzle_diameter_mm: 0.0,
            is_active: false,
        },
    );
    &mut state.nozzles[insert_at]
}

fn sync_active_nozzle_flags(state: &mut PrinterTelemetry) {
    if state.nozzles.is_empty() {
        return;
    }
    let active_idx = state.active_extruder.unwrap_or(0);
    for nozzle in &mut state.nozzles {
        nozzle.is_active = nozzle.index == active_idx;
    }
}

fn merge_vortek_section(state: &mut PrinterTelemetry, vortek_obj: &Map<String, Value>) {
    let rack = state.vortek.get_or_insert_with(VortekRackState::default);

    if let Some(state) = vortek_obj
        .get("holder_state")
        .and_then(Value::as_str)
        .and_then(|raw| VortekHolderState::parse(&normalize_vortek_label(raw)))
    {
        rack.holder_state = state;
    }

    if let Some(pos) = vortek_obj
        .get("holder_position")
        .and_then(Value::as_str)
        .and_then(|raw| VortekHolderPosition::parse(&normalize_vortek_label(raw)))
    {
        rack.holder_position = pos;
    }

    if let Some(slots_arr) = vortek_obj.get("slots").and_then(Value::as_array) {
        for entry in slots_arr {
            let Some(slot_obj) = entry.as_object() else {
                continue;
            };
            let Some(slot_num) = slot_obj.get("slot").and_then(parse_uint::<u8>) else {
                continue;
            };
            if !VortekSlot::is_valid_slot(slot_num) {
                continue;
            }

            if let Some(existing) = rack.slots.iter_mut().find(|s| s.slot == slot_num) {
                apply_vortek_slot_fields(existing, slot_obj);
            } else {
                let mut slot = VortekSlot {
                    slot: slot_num,
                    nozzle_type: String::new(),
                    nozzle_diameter_mm: 0.0,
                    filament_id: None,
                    filament_name: None,
                    wear: None,
                    status: String::new(),
                };
                apply_vortek_slot_fields(&mut slot, slot_obj);
                let insert_at = rack.slots.partition_point(|s| s.slot < slot_num);
                rack.slots.insert(insert_at, slot);
            }
        }
    }
}

fn apply_vortek_slot_fields(slot: &mut VortekSlot, obj: &Map<String, Value>) {
    if let Some(nozzle_type) = obj.get("nozzle_type").and_then(Value::as_str) {
        slot.nozzle_type = nozzle_type.to_owned();
    }
    if let Some(diameter) = obj
        .get("nozzle_diameter_mm")
        .or_else(|| obj.get("nozzle_diameter"))
        .and_then(parse_f32)
    {
        slot.nozzle_diameter_mm = diameter;
    }
    if let Some(val) = obj.get("filament_id") {
        slot.filament_id = parse_non_empty_string(val);
    }
    if let Some(val) = obj.get("filament_name") {
        slot.filament_name = parse_non_empty_string(val);
    }
    if let Some(val) = obj.get("wear") {
        slot.wear = parse_f32(val);
    }
    if let Some(status) = obj.get("status").and_then(Value::as_str) {
        slot.status = status.to_owned();
    }
}

fn merge_lights_report(state: &mut PrinterTelemetry, lights_arr: &[Value]) {
    for entry in lights_arr {
        let Some(obj) = entry.as_object() else {
            continue;
        };
        let Some(node) = obj.get("node").and_then(Value::as_str) else {
            continue;
        };
        let Some(mode_raw) = obj.get("mode").and_then(Value::as_str) else {
            continue;
        };
        if mode_raw.trim().is_empty() {
            continue;
        }
        let mode = LightMode::parse(mode_raw);
        match node {
            LIGHT_NODE_CHAMBER => state.lights.chamber_light = mode,
            LIGHT_NODE_CHAMBER_2 => state.lights.chamber_light2 = Some(mode),
            LIGHT_NODE_WORK => state.lights.work_light = Some(mode),
            _ => {}
        }
    }
}

fn merge_ams_units(state: &mut PrinterTelemetry, units_arr: &[Value]) {
    for entry in units_arr {
        let Some(unit_obj) = entry.as_object() else {
            continue;
        };
        let Some(unit_id) = unit_obj.get("id").and_then(parse_uint::<u8>) else {
            continue;
        };

        let unit = if let Some(pos) = state.ams_units.iter().position(|u| u.id == unit_id) {
            &mut state.ams_units[pos]
        } else {
            let insert_at = state.ams_units.partition_point(|u| u.id < unit_id);
            state.ams_units.insert(
                insert_at,
                AmsUnit {
                    id: unit_id,
                    humidity_level: None,
                    temp_c: None,
                    trays: Vec::new(),
                },
            );
            &mut state.ams_units[insert_at]
        };

        if let Some(humidity) = unit_obj.get("humidity").and_then(parse_uint::<u8>) {
            unit.humidity_level = Some(humidity);
        }
        if let Some(temp) = unit_obj.get("temp").and_then(parse_f32) {
            unit.temp_c = Some(temp);
        }

        if let Some(trays_arr) = unit_obj.get("tray").and_then(Value::as_array) {
            for tray_val in trays_arr {
                let Some(tray_obj) = tray_val.as_object() else {
                    continue;
                };
                let Some(tray_id) = tray_obj.get("id").and_then(parse_uint::<u8>) else {
                    continue;
                };
                let tray = if let Some(pos) = unit.trays.iter().position(|t| t.id == tray_id) {
                    &mut unit.trays[pos]
                } else {
                    let insert_at = unit.trays.partition_point(|t| t.id < tray_id);
                    unit.trays.insert(insert_at, empty_tray(tray_id));
                    &mut unit.trays[insert_at]
                };
                merge_tray_in_place(tray, tray_obj);
            }
        }
    }
}

fn empty_tray(id: u8) -> FilamentTray {
    FilamentTray {
        id,
        material: None,
        color_rgba: None,
        remain_percent: None,
        nozzle_temp_min_c: None,
        nozzle_temp_max_c: None,
        bed_temp_c: None,
        tag_uid: None,
    }
}

fn merge_tray_in_place(tray: &mut FilamentTray, obj: &Map<String, Value>) {
    if let Some(id) = obj.get("id").and_then(parse_uint::<u8>) {
        tray.id = id;
    }
    if let Some(val) = obj.get("tray_type") {
        tray.material = parse_non_empty_string(val);
    }
    if let Some(val) = obj.get("tray_color") {
        tray.color_rgba = parse_non_empty_string(val);
    }
    if let Some(val) = obj.get("remain") {
        tray.remain_percent = parse_i32(val).and_then(|raw| {
            if raw < 0 {
                None
            } else {
                u8::try_from(raw.min(MAX_PERCENT as i32)).ok()
            }
        });
    }
    if let Some(val) = obj.get("nozzle_temp_min") {
        tray.nozzle_temp_min_c = parse_uint::<u16>(val);
    }
    if let Some(val) = obj.get("nozzle_temp_max") {
        tray.nozzle_temp_max_c = parse_uint::<u16>(val);
    }
    if let Some(val) = obj.get("bed_temp") {
        tray.bed_temp_c = parse_uint::<u16>(val);
    }
    if let Some(val) = obj.get("tag_uid") {
        tray.tag_uid = parse_non_empty_string(val);
    }
}

fn parse_hms_alert(obj: &Map<String, Value>) -> Option<HmsAlert> {
    let attr = obj.get("attr").and_then(parse_uint::<u64>)?;
    let code = obj.get("code").and_then(parse_uint::<u64>)?;
    let severity = match (code >> 16) & 0xFFFF {
        HMS_SEVERITY_FATAL => HmsSeverity::Fatal,
        HMS_SEVERITY_SERIOUS => HmsSeverity::Serious,
        HMS_SEVERITY_COMMON => HmsSeverity::Common,
        HMS_SEVERITY_INFO => HmsSeverity::Info,
        _ => HmsSeverity::Unknown,
    };
    let message = obj
        .get("msg")
        .or_else(|| obj.get("message"))
        .and_then(parse_non_empty_string);

    Some(HmsAlert {
        attr,
        code,
        severity,
        message,
    })
}

fn normalize_vortek_label(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_underscore = false;
    for ch in raw.trim().chars() {
        if ch.is_ascii_whitespace() || ch == '-' || ch == '_' {
            if !prev_underscore && !out.is_empty() {
                out.push('_');
                prev_underscore = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_underscore = false;
        }
    }
    if out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        return raw.trim().to_owned();
    }
    out
}

fn parse_bambu_temp_pair(
    val: &Value,
    explicit_target: Option<f32>,
    integer_temp_is_packed: bool,
) -> Option<(f32, Option<f32>)> {
    let raw = parse_f64(val)?;
    if raw >= PACKED_TEMP_THRESHOLD {
        let packed = raw as u64;
        let current = (packed & 0xFFFF) as f32;
        let unpacked_target = ((packed >> 16) & 0xFFFF) as f32;
        return Some((current, explicit_target.or(Some(unpacked_target))));
    }

    if integer_temp_is_packed
        && explicit_target.is_none()
        && let Some(packed) = val.as_u64()
    {
        let current = (packed & 0xFFFF) as f32;
        let unpacked_target = ((packed >> 16) & 0xFFFF) as f32;
        return Some((current, Some(unpacked_target)));
    }

    let current = raw as f32;
    if !current.is_finite() {
        return None;
    }
    Some((current, explicit_target))
}

fn parse_non_empty_string(val: &Value) -> Option<String> {
    let s = val.as_str()?.trim();
    if s.is_empty() {
        None
    } else {
        Some(s.to_owned())
    }
}

fn parse_string_or_num(val: &Value) -> Option<String> {
    if let Some(s) = val.as_str() {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    } else if let Some(n) = val.as_u64() {
        Some(n.to_string())
    } else {
        val.as_i64().map(|n| n.to_string())
    }
}

/// Parses a Bambu MQTT `print_error` value.
/// Returns `None` when malformed (preserve prior state), `Some(None)` when explicitly cleared
/// (`0`, `"0"`, `"00000000"`, `""`), and `Some(Some(code))` for an active non-zero error code.
fn parse_print_error_code(val: &Value) -> Option<Option<NonZeroU64>> {
    if let Some(n) = val.as_u64() {
        return Some(NonZeroU64::new(n));
    }
    let raw = val.as_str()?.trim();
    if raw.is_empty() {
        return Some(None);
    }
    if let Some(hex) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok().map(NonZeroU64::new);
    }
    if raw.contains('-') {
        let valid_segments = raw
            .split('-')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_hexdigit()));
        if !valid_segments {
            return None;
        }
        let compact: String = raw.split('-').collect();
        return u64::from_str_radix(&compact, 16).ok().map(NonZeroU64::new);
    }
    let has_hex_alpha = raw.bytes().any(|b| matches!(b, b'a'..=b'f' | b'A'..=b'F'));
    let is_padded_hex = raw.len() > 1 && raw.starts_with('0');
    if has_hex_alpha || is_padded_hex {
        if !raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u64::from_str_radix(raw, 16).ok().map(NonZeroU64::new)
    } else if raw.bytes().all(|b| b.is_ascii_digit()) {
        raw.parse::<u64>().ok().map(NonZeroU64::new)
    } else {
        None
    }
}

fn parse_uint<T>(val: &Value) -> Option<T>
where
    T: TryFrom<u64> + FromStr,
{
    if let Some(n) = val.as_u64() {
        T::try_from(n).ok()
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<T>().ok()
    } else {
        None
    }
}

fn parse_i32(val: &Value) -> Option<i32> {
    if let Some(n) = val.as_i64() {
        i32::try_from(n).ok()
    } else if let Some(s) = val.as_str() {
        s.trim().parse::<i32>().ok()
    } else {
        None
    }
}

fn parse_f32(val: &Value) -> Option<f32> {
    parse_f64(val).map(|n| n as f32).filter(|v| v.is_finite())
}

fn parse_f64(val: &Value) -> Option<f64> {
    if let Some(n) = val.as_f64() {
        if n.is_finite() { Some(n) } else { None }
    } else if let Some(s) = val.as_str() {
        let parsed = s.trim().parse::<f64>().ok()?;
        if parsed.is_finite() {
            Some(parsed)
        } else {
            None
        }
    } else {
        None
    }
}

fn parse_fan_percent(val: &Value) -> Option<u8> {
    let raw = parse_uint::<u32>(val)?;
    if raw <= BAMBU_FAN_SPEED_MAX_STEP {
        let pct = (raw * MAX_PERCENT + (BAMBU_FAN_SPEED_MAX_STEP / 2)) / BAMBU_FAN_SPEED_MAX_STEP;
        u8::try_from(pct.min(MAX_PERCENT)).ok()
    } else {
        u8::try_from(raw.min(MAX_PERCENT)).ok()
    }
}

fn parse_wifi_dbm(val: &Value) -> Option<i32> {
    if let Some(n) = val.as_i64() {
        return i32::try_from(n).ok();
    }
    let raw = val.as_str()?.trim();
    let stripped = raw
        .strip_suffix("dBm")
        .or_else(|| raw.strip_suffix("dbm"))
        .or_else(|| raw.strip_suffix("DBM"))
        .unwrap_or(raw)
        .trim();
    stripped.parse::<i32>().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sparse_delta_merge_bit_packed_temps_vortek_and_acs_detection() -> Result<(), PrintError> {
        let packed_nozzle: u64 = (220 << 16) | 215;
        let full = format!(
            r#"{{
                "print": {{
                    "command": "push_status",
                    "gcode_state": "RUNNING",
                    "mc_percent": 42,
                    "bed_temper": 60.0,
                    "device": {{
                        "extruder": {{ "info": [{{ "id": 0, "temp": {packed_nozzle}, "type": "HS01" }}] }},
                        "vortek": {{ "holder_state": "Picking hotend", "holder_position": "Position A", "slots": [{{ "slot": 1, "nozzle_type": "HS01", "nozzle_diameter_mm": 0.4, "status": "docked" }}] }}
                    }}
                }}
            }}"#
        );
        let ReportOutcome::TelemetryUpdated(t1) = apply_report_patch(None, full.as_bytes())? else {
            return Err(PrintError::ProtocolError("expected TelemetryUpdated".to_owned()));
        };
        assert_eq!(t1.print_percent, Some(42));
        assert_eq!(t1.nozzles[0].temp_c, 215.0);
        assert_eq!(t1.nozzles[0].target_temp_c, 220.0);
        assert_eq!(
            t1.vortek.as_ref().map(|v| &v.holder_state),
            Some(&VortekHolderState::PickingHotend)
        );

        let delta = br#"{"print":{"command":"push_status","mc_percent":43}}"#;
        let ReportOutcome::TelemetryUpdated(t2) = apply_report_patch(Some(&t1), delta)? else {
            return Err(PrintError::ProtocolError("expected TelemetryUpdated".to_owned()));
        };
        assert_eq!(t2.print_percent, Some(43));
        assert_eq!(t2.bed_temp_c, Some(60.0));

        let acs = br#"{"print":{"result":"failed","reason":"command verification failed"}}"#;
        assert!(matches!(
            apply_report_patch(Some(&t2), acs),
            Err(PrintError::DeveloperModeRequired(_))
        ));
        Ok(())
    }

    #[test]
    fn parses_print_error_numeric_hex_deltas_and_clears_on_zero() -> Result<(), PrintError> {
        // 1. Numeric decimal encoding of 0x05008051 (build-plate mismatch) with HMS alert.
        let initial = br#"{
            "print": {
                "command": "push_status",
                "gcode_state": "PAUSE",
                "print_error": 83918929,
                "hms": [{ "attr": 83886080, "code": 65537, "msg": "Build plate mismatch" }]
            }
        }"#;
        let ReportOutcome::TelemetryUpdated(t1) = apply_report_patch(None, initial)? else {
            return Err(PrintError::ProtocolError("expected TelemetryUpdated".to_owned()));
        };
        assert_eq!(t1.print_error, NonZeroU64::new(0x0500_8051));
        assert_eq!(t1.hms_alerts.len(), 1);
        assert_eq!(t1.hms_alerts[0].severity, HmsSeverity::Fatal);

        // 2. Sparse delta omitting print_error preserves prior value.
        let delta = br#"{"print":{"command":"push_status","mc_percent":12}}"#;
        let ReportOutcome::TelemetryUpdated(t2) = apply_report_patch(Some(&t1), delta)? else {
            return Err(PrintError::ProtocolError("expected TelemetryUpdated".to_owned()));
        };
        assert_eq!(t2.print_error, NonZeroU64::new(0x0500_8051));
        assert_eq!(t2.print_percent, Some(12));

        // 3. Explicit print_error: 0 clears prior error.
        let cleared = br#"{"print":{"print_error":0}}"#;
        let ReportOutcome::TelemetryUpdated(t3) = apply_report_patch(Some(&t2), cleared)? else {
            return Err(PrintError::ProtocolError("expected TelemetryUpdated".to_owned()));
        };
        assert_eq!(t3.print_error, None);

        // 4. String encodings: 0-padded hex, 0x-prefixed hex, hyphenated hex, decimal string, and clear.
        for (raw, expected) in [
            (r#"{"print":{"print_error":"05008051"}}"#, NonZeroU64::new(0x0500_8051)),
            (r#"{"print":{"print_error":"0x05008051"}}"#, NonZeroU64::new(0x0500_8051)),
            (r#"{"print":{"print_error":"0500-8051"}}"#, NonZeroU64::new(0x0500_8051)),
            (r#"{"print":{"print_error":"83918929"}}"#, NonZeroU64::new(0x0500_8051)),
            (r#"{"print":{"print_error":"0300800F"}}"#, NonZeroU64::new(0x0300_800F)),
            (r#"{"print":{"print_error":"00000000"}}"#, None),
            (r#"{"print":{"print_error":"0"}}"#, None),
            (r#"{"print":{"print_error":""}}"#, None),
        ] {
            let ReportOutcome::TelemetryUpdated(t) = apply_report_patch(Some(&t1), raw.as_bytes())?
            else {
                return Err(PrintError::ProtocolError(format!(
                    "expected TelemetryUpdated for {raw}"
                )));
            };
            assert_eq!(t.print_error, expected, "mismatch for {raw}");
        }

        // 5. Negative, signed, and malformed print_error values do not clobber existing state.
        for malformed in [
            r#"{"print":{"print_error":-1}}"#,
            r#"{"print":{"print_error":"-1"}}"#,
            r#"{"print":{"print_error":"-0"}}"#,
            r#"{"print":{"print_error":"+1"}}"#,
            r#"{"print":{"print_error":"0x+1"}}"#,
            r#"{"print":{"print_error":"0500--8051"}}"#,
            r#"{"print":{"print_error":"0500-8051-"}}"#,
            r#"{"print":{"print_error":"not-a-code"}}"#,
        ] {
            let ReportOutcome::TelemetryUpdated(t_keep) =
                apply_report_patch(Some(&t1), malformed.as_bytes())?
            else {
                return Err(PrintError::ProtocolError(format!(
                    "expected TelemetryUpdated for {malformed}"
                )));
            };
            assert_eq!(
                t_keep.print_error,
                NonZeroU64::new(0x0500_8051),
                "malformed input must preserve prior print_error: {malformed}"
            );
        }
        Ok(())
    }
}
