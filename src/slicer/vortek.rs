// SPDX-License-Identifier: Apache-2.0

//! Pure, deterministic H2C Vortek / H2D / single-nozzle filament slot planner and AMS mapping.

use std::collections::{HashMap, HashSet};
use std::str::FromStr;

use serde::Serialize;

use crate::core::{
    AmsMapping, AmsSlotRef, EXTERNAL_SPOOL_TRAY_ID, FilamentTray, NozzleState, PrintError,
    PrinterModel, PrinterTelemetry, TempCaps, UNUSED_AMS_SLOT_REF,
};
use crate::slicer::error::SlotMapError;
use crate::slicer::inspect::{ProjectSettingsSummary, SlicedPlateManifest};

pub const H2C_MAX_HOTEND_TEMP_C: u16 = 350;
const FIRST_SENTINEL_AMS_ID: u8 = EXTERNAL_SPOOL_TRAY_ID;
const MAX_FILAMENT_SLOT: u32 = 254;
const H2C_MAX_RACK_INDEX: u8 = 6;
const ABRASIVE_MATERIALS: [&str; 6] = ["PA-CF", "PAHT-CF", "PETG-CF", "PLA-CF", "ABS-GF", "ASA-CF"];
const DIAMETER_EPSILON_MM: f32 = 1e-3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowClass {
    Standard,
    HighFlow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FlowMode {
    Standard,
    HighFlow,
    Hybrid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NozzleMaterial {
    HardenedSteel,
    StainlessSteel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FeedSide {
    Left,
    Right,
    Both,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HotendSlot {
    pub index: u8,
    pub diameter_mm: f32,
    pub flow: FlowClass,
    pub material: NozzleMaterial,
    pub max_temp_c: u16,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub enum PrinterToolheadTopology {
    VortekMultiHotendH2C {
        left: HotendSlot,
        rack: Vec<HotendSlot>,
    },
    DualExtruderH2D {
        left: HotendSlot,
        right: HotendSlot,
    },
    SingleNozzle {
        nozzle: HotendSlot,
    },
}

impl PrinterToolheadTopology {
    pub fn h2c(left: HotendSlot, rack: Vec<HotendSlot>) -> Result<Self, SlotMapError> {
        let topology = Self::VortekMultiHotendH2C { left, rack };
        topology.validate()?;
        Ok(topology)
    }

    pub fn h2d(left: HotendSlot, right: HotendSlot) -> Result<Self, SlotMapError> {
        let topology = Self::DualExtruderH2D { left, right };
        topology.validate()?;
        Ok(topology)
    }

    pub fn single(nozzle: HotendSlot) -> Result<Self, SlotMapError> {
        let topology = Self::SingleNozzle { nozzle };
        topology.validate()?;
        Ok(topology)
    }

    pub fn validate(&self) -> Result<(), SlotMapError> {
        let invalid = |reason: String| Err(SlotMapError::InvalidTopology { reason });
        let hotends = self.hotends();
        if let Some(bad) = hotends
            .iter()
            .find(|h| !h.diameter_mm.is_finite() || h.diameter_mm <= 0.0)
        {
            return invalid(format!("hotend {} has invalid diameter", bad.index));
        }
        let expected: Vec<u8> = match self {
            Self::VortekMultiHotendH2C { rack, .. } => {
                if rack.len() > usize::from(H2C_MAX_RACK_INDEX) {
                    return invalid(format!(
                        "H2C rack holds at most {H2C_MAX_RACK_INDEX} hotends"
                    ));
                }
                if let Some(hot) = hotends
                    .iter()
                    .find(|h| h.max_temp_c > H2C_MAX_HOTEND_TEMP_C)
                {
                    return invalid(format!(
                        "hotend {} max {} °C exceeds H2C cap {H2C_MAX_HOTEND_TEMP_C} °C",
                        hot.index, hot.max_temp_c
                    ));
                }
                let mut seen = HashSet::new();
                if let Some(bad) = rack
                    .iter()
                    .find(|h| !(1..=H2C_MAX_RACK_INDEX).contains(&h.index) || !seen.insert(h.index))
                {
                    return invalid(format!("H2C rack index {} invalid or duplicate", bad.index));
                }
                std::iter::once(0)
                    .chain(rack.iter().map(|h| h.index))
                    .collect()
            }
            Self::DualExtruderH2D { .. } => vec![0, 1],
            Self::SingleNozzle { .. } => vec![0],
        };
        let actual: Vec<u8> = hotends.iter().map(|h| h.index).collect();
        if actual != expected {
            return invalid(format!("hotend indices {actual:?}, expected {expected:?}"));
        }
        Ok(())
    }

    pub fn hotends(&self) -> Vec<&HotendSlot> {
        match self {
            Self::VortekMultiHotendH2C { left, rack } => {
                std::iter::once(left).chain(rack.iter()).collect()
            }
            Self::DualExtruderH2D { left, right } => vec![left, right],
            Self::SingleNozzle { nozzle } => vec![nozzle],
        }
    }

    pub fn hotend_side(&self, index: u8) -> Option<FeedSide> {
        self.hotends().iter().find(|h| h.index == index)?;
        Some(match (self, index) {
            (Self::SingleNozzle { .. }, _) => FeedSide::Both,
            (_, 0) => FeedSide::Left,
            _ => FeedSide::Right,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TraySource {
    Ams { ams_id: u8, slot_id: u8 },
    External,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LoadedTray {
    pub source: TraySource,
    pub material: String,
    pub color: Option<String>,
    pub feed: FeedSide,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PlateFilament {
    pub slot: u32,
    pub material: String,
    pub color: Option<String>,
    pub used_g: f64,
    pub nozzle_temp_c: u16,
    pub nozzle_diameter_mm: f32,
    pub flow: FlowClass,
    pub extruder: Option<u8>,
}

pub fn plate_filaments(
    plate: &SlicedPlateManifest,
    settings: Option<&ProjectSettingsSummary>,
) -> Result<Vec<PlateFilament>, SlotMapError> {
    plate
        .filaments
        .iter()
        .map(|usage| {
            let invalid = |reason: &str| SlotMapError::InvalidPlateFilament {
                filament_slot: usage.id,
                reason: reason.to_owned(),
            };
            let material = usage
                .filament_type
                .clone()
                .filter(|m| !m.trim().is_empty())
                .ok_or_else(|| invalid("missing filament type"))?;
            let temp = usage
                .id
                .checked_sub(1)
                .and_then(|i| {
                    settings?
                        .nozzle_temperatures_c
                        .get(usize::try_from(i).ok()?)
                })
                .copied()
                .filter(|t| t.is_finite() && *t > 0.0 && *t <= f64::from(u16::MAX))
                .ok_or_else(|| invalid("missing or invalid nozzle temperature"))?;
            let diameter = usage
                .nozzle_diameter
                .filter(|d| d.is_finite() && *d > 0.0)
                .ok_or_else(|| invalid("missing nozzle diameter"))?;
            let high_flow = usage
                .volume_type
                .as_deref()
                .is_some_and(|v| v.to_ascii_lowercase().contains("high flow"));
            let extruder = usage
                .group_id
                .as_deref()
                .map(|g| {
                    g.trim()
                        .parse::<u8>()
                        .map_err(|_| invalid("group_id is not an extruder index"))
                })
                .transpose()?;
            Ok(PlateFilament {
                slot: usage.id,
                material,
                color: usage.color.clone(),
                used_g: usage.used_g.unwrap_or(0.0),
                nozzle_temp_c: temp.round() as u16,
                nozzle_diameter_mm: diameter as f32,
                flow: if high_flow {
                    FlowClass::HighFlow
                } else {
                    FlowClass::Standard
                },
                extruder,
            })
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotOverride {
    Tray {
        filament_slot: u32,
        source: TraySource,
    },
    Nozzle {
        filament_slot: u32,
        hotend_index: u8,
    },
}

impl FromStr for SlotOverride {
    type Err = SlotMapError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let invalid = |reason: &str| SlotMapError::InvalidOverride {
            input: raw.to_owned(),
            reason: reason.to_owned(),
        };
        let parse_u8 = |s: &str| {
            s.parse::<u8>()
                .ok()
                .filter(|_| s.bytes().all(|b| b.is_ascii_digit()))
        };
        let (slot, target) = raw
            .split_once('=')
            .ok_or_else(|| invalid("expected <slot>=<target>"))?;
        let filament_slot = slot
            .parse::<u32>()
            .ok()
            .filter(|s| {
                (1..=MAX_FILAMENT_SLOT).contains(s) && slot.bytes().all(|b| b.is_ascii_digit())
            })
            .ok_or_else(|| invalid("slot must be an integer in 1..=254"))?;
        if target == "ext" {
            return Ok(Self::Tray {
                filament_slot,
                source: TraySource::External,
            });
        }
        if let Some(index) = target.strip_prefix("nozzle:") {
            let hotend_index = parse_u8(index)
                .filter(|i| *i <= H2C_MAX_RACK_INDEX)
                .ok_or_else(|| invalid("hotend index must be 0..=6"))?;
            return Ok(Self::Nozzle {
                filament_slot,
                hotend_index,
            });
        }
        let (ams_id, slot_id) = target
            .strip_prefix("ams")
            .and_then(|rest| rest.split_once(':'))
            .and_then(|(a, s)| Some((parse_u8(a)?, parse_u8(s)?)))
            .ok_or_else(|| invalid("target must be ams<unit>:<tray>, ext, or nozzle:<index>"))?;
        if ams_id >= FIRST_SENTINEL_AMS_ID || slot_id > 3 {
            return Err(invalid("AMS unit must be < 254 and tray 0..=3"));
        }
        Ok(Self::Tray {
            filament_slot,
            source: TraySource::Ams { ams_id, slot_id },
        })
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SlotAssignment {
    pub filament_slot: u32,
    pub source: TraySource,
    pub hotend_index: u8,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SlotMappingPlan {
    pub nozzle_diameter_mm: f32,
    pub flow_mode: FlowMode,
    pub assignments: Vec<SlotAssignment>,
    pub mapping: AmsMapping,
    pub use_ams: bool,
}

fn is_abrasive(material: &str) -> bool {
    let upper = material.trim().to_ascii_uppercase();
    ABRASIVE_MATERIALS.contains(&upper.as_str()) || upper.ends_with("-CF") || upper.ends_with("-GF")
}

fn feed_reaches(feed: FeedSide, side: FeedSide) -> bool {
    feed == FeedSide::Both || side == FeedSide::Both || feed == side
}

fn check_hotend(
    filament: &PlateFilament,
    tray: &LoadedTray,
    hotend: &HotendSlot,
    side: FeedSide,
) -> Result<(), SlotMapError> {
    if (hotend.diameter_mm - filament.nozzle_diameter_mm).abs() > DIAMETER_EPSILON_MM {
        return Err(SlotMapError::MixedNozzleDiameter {
            expected_mm: filament.nozzle_diameter_mm,
            found_mm: hotend.diameter_mm,
        });
    }
    if is_abrasive(&filament.material) && hotend.material != NozzleMaterial::HardenedSteel {
        return Err(SlotMapError::AbrasiveRequiresHardenedNozzle {
            filament_slot: filament.slot,
            material: filament.material.clone(),
            hotend_index: hotend.index,
        });
    }
    if filament.nozzle_temp_c > hotend.max_temp_c {
        return Err(SlotMapError::TemperatureExceedsHotendLimit {
            filament_slot: filament.slot,
            nozzle_temp_c: filament.nozzle_temp_c,
            hotend_index: hotend.index,
            max_temp_c: hotend.max_temp_c,
        });
    }
    if !feed_reaches(tray.feed, side) {
        return Err(SlotMapError::FeedUnavailable {
            filament_slot: filament.slot,
            feed: tray.feed,
            hotend_index: hotend.index,
        });
    }
    Ok(())
}

fn rgb(raw: &str) -> Option<String> {
    let hex = raw.trim().trim_start_matches('#');
    let rgb = hex.get(..6).filter(|_| matches!(hex.len(), 6 | 8))?;
    rgb.bytes()
        .all(|b| b.is_ascii_hexdigit())
        .then(|| rgb.to_ascii_uppercase())
}

fn pick_tray(
    filament: &PlateFilament,
    trays: &[LoadedTray],
    used: &HashSet<TraySource>,
) -> Result<LoadedTray, SlotMapError> {
    let candidates: Vec<&LoadedTray> = trays
        .iter()
        .filter(|t| {
            !used.contains(&t.source) && t.material.eq_ignore_ascii_case(&filament.material)
        })
        .collect();
    let color_match = |t: &&&LoadedTray| match (&t.color, &filament.color) {
        (Some(a), Some(b)) => rgb(a).is_some_and(|a| rgb(b) == Some(a)),
        _ => false,
    };
    candidates
        .iter()
        .find(color_match)
        .or_else(|| candidates.first())
        .map(|t| (*t).clone())
        .ok_or_else(|| SlotMapError::NoMatchingTray {
            filament_slot: filament.slot,
            material: filament.material.clone(),
        })
}

fn on_extruder(topology: &PrinterToolheadTopology, index: u8, extruder: u8) -> bool {
    match topology {
        PrinterToolheadTopology::VortekMultiHotendH2C { .. } => {
            (index == 0) == (extruder == 0) && extruder <= 1
        }
        PrinterToolheadTopology::DualExtruderH2D { .. } => index == extruder,
        PrinterToolheadTopology::SingleNozzle { .. } => extruder == 0,
    }
}

pub fn plan_filament_slots(
    topology: &PrinterToolheadTopology,
    loaded_trays: &[LoadedTray],
    plate_filaments: &[PlateFilament],
    overrides: &[SlotOverride],
) -> Result<SlotMappingPlan, SlotMapError> {
    topology.validate()?;
    let mut filaments: Vec<&PlateFilament> = plate_filaments.iter().collect();
    filaments.sort_by(|a, b| b.used_g.total_cmp(&a.used_g).then(a.slot.cmp(&b.slot)));
    let heaviest = filaments
        .first()
        .ok_or_else(|| SlotMapError::InvalidPlateFilament {
            filament_slot: 0,
            reason: "plate has no filaments".to_owned(),
        })?;
    let heaviest_slot = heaviest.slot;
    let diameter = heaviest.nozzle_diameter_mm;

    let mut seen_slots = HashSet::new();
    for f in &filaments {
        if !(1..=MAX_FILAMENT_SLOT).contains(&f.slot) || !seen_slots.insert(f.slot) {
            return Err(SlotMapError::InvalidPlateFilament {
                filament_slot: f.slot,
                reason: "slot out of range or duplicated".to_owned(),
            });
        }
        if (f.nozzle_diameter_mm - diameter).abs() > DIAMETER_EPSILON_MM {
            return Err(SlotMapError::MixedNozzleDiameter {
                expected_mm: diameter,
                found_mm: f.nozzle_diameter_mm,
            });
        }
        if f.extruder.is_none() && !matches!(topology, PrinterToolheadTopology::SingleNozzle { .. })
        {
            return Err(SlotMapError::InvalidPlateFilament {
                filament_slot: f.slot,
                reason: "the slicer reported no extruder for it on a multi-extruder printer"
                    .to_owned(),
            });
        }
    }

    let mut tray_overrides = HashMap::new();
    let mut nozzle_overrides = HashMap::new();
    for o in overrides {
        let (slot, fresh) = match *o {
            SlotOverride::Tray {
                filament_slot,
                source,
            } => (
                filament_slot,
                tray_overrides.insert(filament_slot, source).is_none(),
            ),
            SlotOverride::Nozzle {
                filament_slot,
                hotend_index,
            } => (
                filament_slot,
                nozzle_overrides
                    .insert(filament_slot, hotend_index)
                    .is_none(),
            ),
        };
        if !seen_slots.contains(&slot) || !fresh {
            return Err(SlotMapError::InvalidOverride {
                input: format!("{o:?}"),
                reason: "slot not on plate or overridden twice".to_owned(),
            });
        }
    }

    let mut used_trays = HashSet::new();
    let mut trays: HashMap<u32, LoadedTray> = HashMap::new();
    for f in &filaments {
        let Some(source) = tray_overrides.get(&f.slot) else {
            continue;
        };
        let refuse = |reason: &str| SlotMapError::InvalidOverride {
            input: format!("{}={source:?}", f.slot),
            reason: reason.to_owned(),
        };
        let tray = loaded_trays
            .iter()
            .find(|t| t.source == *source)
            .ok_or_else(|| refuse("tray is not loaded"))?;
        if !tray.material.eq_ignore_ascii_case(&f.material) {
            return Err(refuse(&format!(
                "tray holds {}, filament needs {}",
                tray.material, f.material
            )));
        }
        if !used_trays.insert(tray.source) {
            return Err(refuse("tray already overridden for another filament"));
        }
        trays.insert(f.slot, tray.clone());
    }
    for f in &filaments {
        if trays.contains_key(&f.slot) {
            continue;
        }
        let tray = pick_tray(f, loaded_trays, &used_trays)?;
        used_trays.insert(tray.source);
        trays.insert(f.slot, tray);
    }

    let hotends = topology.hotends();
    let check = |f: &PlateFilament, tray: &LoadedTray, h: &HotendSlot| match topology
        .hotend_side(h.index)
    {
        Some(side) => check_hotend(f, tray, h, side),
        None => Err(SlotMapError::NoCompatibleHotend {
            filament_slot: f.slot,
        }),
    };
    let allowed = |f: &PlateFilament, h: &HotendSlot| {
        f.extruder.is_none_or(|e| on_extruder(topology, h.index, e))
    };
    let preference: Vec<&HotendSlot> = hotends
        .iter()
        .filter(|h| h.index != 0)
        .chain(hotends.iter().filter(|h| h.index == 0))
        .copied()
        .collect();

    let mut chosen: HashMap<u32, u8> = HashMap::new();
    let mut used_hotends: HashSet<u8> = HashSet::new();
    for f in &filaments {
        let Some(&index) = nozzle_overrides.get(&f.slot) else {
            continue;
        };
        let hotend = hotends.iter().find(|h| h.index == index).ok_or_else(|| {
            SlotMapError::InvalidOverride {
                input: format!("{}=nozzle:{index}", f.slot),
                reason: "hotend not present on this toolhead".to_owned(),
            }
        })?;
        if !allowed(f, hotend) {
            return Err(SlotMapError::InvalidOverride {
                input: format!("{}=nozzle:{index}", f.slot),
                reason: "the slicer printed this filament on another extruder".to_owned(),
            });
        }
        let tray = trays.get(&f.slot).ok_or(SlotMapError::NoCompatibleHotend {
            filament_slot: f.slot,
        })?;
        check(f, tray, hotend)?;
        chosen.insert(f.slot, index);
        used_hotends.insert(index);
    }

    let unpinned: Vec<&PlateFilament> = filaments
        .iter()
        .filter(|f| !chosen.contains_key(&f.slot))
        .copied()
        .collect();
    for f in unpinned {
        let tray = trays.get(&f.slot).ok_or(SlotMapError::NoCompatibleHotend {
            filament_slot: f.slot,
        })?;
        let passes = |h: &&&HotendSlot| allowed(f, h) && check(f, tray, h).is_ok();
        let unused = |h: &&&HotendSlot| !used_hotends.contains(&h.index);
        let left = hotends
            .iter()
            .filter(|h| f.slot == heaviest_slot && h.index == 0)
            .find(|h| unused(h) && passes(h));
        let pick = left
            .or_else(|| {
                preference
                    .iter()
                    .find(|h| unused(h) && h.flow == f.flow && passes(h))
            })
            .or_else(|| preference.iter().find(|h| unused(h) && passes(h)))
            .or_else(|| preference.iter().find(passes));
        let index = match pick {
            Some(h) => h.index,
            None => {
                return Err(hotends
                    .iter()
                    .filter(|h| allowed(f, h))
                    .find_map(|h| check(f, tray, h).err())
                    .unwrap_or(SlotMapError::NoCompatibleHotend {
                        filament_slot: f.slot,
                    }));
            }
        };
        chosen.insert(f.slot, index);
        used_hotends.insert(index);
    }

    let mut assignments: Vec<SlotAssignment> = filaments
        .iter()
        .filter_map(|f| {
            Some(SlotAssignment {
                filament_slot: f.slot,
                source: trays.get(&f.slot)?.source,
                hotend_index: *chosen.get(&f.slot)?,
            })
        })
        .collect();
    assignments.sort_by_key(|a| a.filament_slot);

    let flows: HashSet<FlowClass> = hotends
        .iter()
        .filter(|h| used_hotends.contains(&h.index))
        .map(|h| h.flow)
        .collect();
    let flow_mode = match (
        flows.contains(&FlowClass::Standard),
        flows.contains(&FlowClass::HighFlow),
    ) {
        (true, true) => FlowMode::Hybrid,
        (false, true) => FlowMode::HighFlow,
        _ => FlowMode::Standard,
    };

    let max_slot = assignments
        .iter()
        .map(|a| a.filament_slot)
        .max()
        .unwrap_or(0);
    let refs = (1..=max_slot)
        .map(|slot| {
            match assignments
                .iter()
                .find(|a| a.filament_slot == slot)
                .map(|a| a.source)
            {
                None => Ok(UNUSED_AMS_SLOT_REF),
                Some(TraySource::External) => Ok(AmsSlotRef::external_spool()),
                Some(TraySource::Ams { ams_id, slot_id }) if ams_id < FIRST_SENTINEL_AMS_ID => {
                    Ok(AmsSlotRef { ams_id, slot_id })
                }
                Some(TraySource::Ams { ams_id, .. }) => Err(PrintError::InvalidAmsMapping(
                    format!("AMS unit {ams_id} collides with the external/unused sentinel"),
                )),
            }
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mapping = if refs.iter().any(|r| r.to_legacy_index().is_none()) {
        AmsMapping::from_v2_only(refs)
    } else {
        AmsMapping::from_slot_refs(refs)?
    };

    Ok(SlotMappingPlan {
        nozzle_diameter_mm: diameter,
        flow_mode,
        use_ams: assignments
            .iter()
            .any(|a| matches!(a.source, TraySource::Ams { .. })),
        assignments,
        mapping,
    })
}

fn nozzle_kind(nozzle_type: &str) -> (NozzleMaterial, FlowClass) {
    let lower = nozzle_type.trim().to_ascii_lowercase();
    let hardened = lower.contains("hardened") || lower.starts_with("hs") || lower.starts_with("hh");
    let high_flow =
        lower.contains("high_flow") || lower.contains("high flow") || lower.starts_with("hh");
    (
        if hardened {
            NozzleMaterial::HardenedSteel
        } else {
            NozzleMaterial::StainlessSteel
        },
        if high_flow {
            FlowClass::HighFlow
        } else {
            FlowClass::Standard
        },
    )
}

fn hotend_from(index: u8, nozzle_type: &str, diameter_mm: f32, max_temp_c: u16) -> HotendSlot {
    let (material, flow) = nozzle_kind(nozzle_type);
    HotendSlot {
        index,
        diameter_mm,
        flow,
        material,
        max_temp_c,
    }
}

pub fn topology_from_telemetry(
    model: &PrinterModel,
    telemetry: &PrinterTelemetry,
    vortek_hotends: Option<u8>,
) -> Result<PrinterToolheadTopology, SlotMapError> {
    let invalid = |reason: String| SlotMapError::InvalidTopology { reason };
    let max_temp_c = TempCaps::for_model(model).nozzle_c;
    let nozzle = |index: u8| {
        telemetry
            .nozzles
            .iter()
            .find(|n| n.index == index)
            .map(|n: &NozzleState| {
                hotend_from(index, &n.nozzle_type, n.nozzle_diameter_mm, max_temp_c)
            })
            .ok_or_else(|| invalid(format!("printer reports no nozzle {index}")))
    };
    match model {
        PrinterModel::H2C => {
            let mut rack: Vec<HotendSlot> = telemetry
                .vortek
                .iter()
                .flat_map(|v| v.slots.iter())
                .filter(|s| s.nozzle_diameter_mm > 0.0)
                .map(|s| hotend_from(s.slot, &s.nozzle_type, s.nozzle_diameter_mm, max_temp_c))
                .collect();
            rack.sort_by_key(|h| h.index);
            if let Some(cap) = vortek_hotends
                && rack.len() > usize::from(cap)
            {
                return Err(invalid(format!(
                    "config allows {cap} Vortek hotends; the printer reports {} docked",
                    rack.len()
                )));
            }
            PrinterToolheadTopology::h2c(nozzle(0)?, rack)
        }
        PrinterModel::H2D => PrinterToolheadTopology::h2d(nozzle(0)?, nozzle(1)?),
        PrinterModel::Unknown(raw) => Err(invalid(format!("unknown printer model '{raw}'"))),
        _ => PrinterToolheadTopology::single(nozzle(0)?),
    }
}

pub fn loaded_trays(
    telemetry: &PrinterTelemetry,
    ams_units: Option<u8>,
) -> Result<Vec<LoadedTray>, SlotMapError> {
    if let Some(cap) = ams_units
        && telemetry.ams_units.len() > usize::from(cap)
    {
        return Err(SlotMapError::InvalidTopology {
            reason: format!(
                "config allows {cap} AMS units; the printer reports {}",
                telemetry.ams_units.len()
            ),
        });
    }
    let loaded = |source: TraySource, tray: &FilamentTray| {
        let material = tray
            .material
            .as_deref()
            .map(str::trim)
            .filter(|m| !m.is_empty())?;
        Some(LoadedTray {
            source,
            material: material.to_owned(),
            color: tray.color_rgba.clone(),
            feed: FeedSide::Both,
        })
    };
    Ok(telemetry
        .ams_units
        .iter()
        .flat_map(|unit| {
            unit.trays.iter().filter_map(move |tray| {
                loaded(
                    TraySource::Ams {
                        ams_id: unit.id,
                        slot_id: tray.id,
                    },
                    tray,
                )
            })
        })
        .chain(
            telemetry
                .vt_tray
                .iter()
                .filter_map(|tray| loaded(TraySource::External, tray)),
        )
        .collect())
}
