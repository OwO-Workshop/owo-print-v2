// SPDX-License-Identifier: Apache-2.0

//! Headless local `OrcaSlicer` / `BambuStudio` CLI runner, hardened `.3mf` archive
//! inspector, H2C Vortek / AMS slot planner, and color-to-AMS tray matcher.

pub mod backend;
pub mod color;
pub mod discovery;
pub mod error;
pub mod inspect;
pub mod model_settings;
mod pgroup;
pub mod profiles;
pub mod vortek;

#[cfg(any(test, feature = "sim"))]
pub use backend::MockSlicerBackend;
pub use backend::{
    ArgvBuilder, BatchAction, BedType, CliSlicerBackend, DEFAULT_PROBE_TIMEOUT_SECS,
    DEFAULT_SLICE_TIMEOUT_SECS, MAX_STDIO_CAPTURE_BYTES, ModelInfo, SliceOutput, SlicePlateTarget,
    SliceRequest, SlicerBackend, SlicerProbe,
};
pub use color::{ColorMatch, ColorMatchError, match_tray_by_color};
pub use discovery::{
    ENV_SLICER_BIN, SlicerBinary, SlicerKind, discover_slicer, discover_slicer_with,
    validate_slicer_executable,
};
pub use error::{InspectError, PlateError, SlicerError, SlotMapError};
pub use inspect::{
    FilamentUsage, InspectLimits, InspectOptions, MAX_ARCHIVE_FILE_BYTES, MAX_COMPRESSION_RATIO,
    MAX_CONFIG_ENTRY_BYTES, MAX_CUMULATIVE_INSPECT_BYTES, MAX_GCODE_HEADER_BYTES,
    MAX_MD5_ENTRY_BYTES, MAX_PNG_DIMENSION, MAX_PNG_ENTRY_BYTES, MAX_XML_DEPTH,
    MAX_ZIP_ENTRY_COUNT, MIN_RATIO_CHECK_BYTES, ModelExtruderBinding, PNG_SIGNATURE, PlateObject,
    PlateThumbnail, ProjectSettingsSummary, SENTINEL_UNUSED_FILAMENT_ID, SlicedArchiveManifest,
    SlicedPlateManifest, inspect_3mf, inspect_3mf_reader, inspect_3mf_with_options,
};
pub use model_settings::PartFilament;
pub use profiles::{
    CheckedPresets, MAX_PRESET_BYTES, Preset, PresetKind, check_presets,
    flatten_presets_for_bundle, load_preset,
};
pub use vortek::{
    FeedSide, FlowClass, FlowMode, H2C_MAX_HOTEND_TEMP_C, HotendSlot, LoadedTray, NozzleMaterial,
    PlateFilament, PrinterToolheadTopology, SlotAssignment, SlotMappingPlan, SlotOverride,
    TraySource, loaded_trays, plan_filament_slots, plate_filaments, topology_from_telemetry,
};
