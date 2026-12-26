// SPDX-License-Identifier: Apache-2.0

//! Tier 1 + Tier 2/4 tests for H2C preset embedding/seeding, `check_presets()` enforcement,
//! strict bundle flattening, `OrcaSlicer` -> `BambuStudio` fallback, `--curr-bed-type` omission,
//! macOS `/tmp` canonicalization + unique output paths, unsliced `.3mf` rejection, G-code safety
//! scanning, and consecutive real `BambuStudio.app` slicing of `assets/3DBenchy.stl`.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use md5::{Digest, Md5};
use owo_printd::core::domain::PrinterModel;
use owo_printd::core::safety::TempCaps;
use owo_printd::slicer::{
    ArgvBuilder, BedType, CliSlicerBackend, EMBEDDED_H2C_FILAMENT_PRESET,
    EMBEDDED_H2C_MACHINE_PRESET, EMBEDDED_H2C_PROCESS_PRESET, InspectError, InspectOptions,
    PresetKind, SLICE_GCODE_FORBIDDEN_COMMANDS, SliceRequest, SlicerBackend, SlicerBinary,
    SlicerError, SlicerKind, canonicalize_output_path, check_presets, discover_slicer,
    discover_slicer_with, flatten_presets_for_bundle, inspect_3mf_with_options,
    inspect_plate_gcode_safety, load_preset, scan_gcode_safety, seed_h2c_presets,
    unique_slice_output_path,
};
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let raw = std::env::temp_dir().join(format!(
            "owo-slicer-h2c-{label}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&raw);
        fs::create_dir_all(&raw)?;
        fs::set_permissions(&raw, fs::Permissions::from_mode(0o700))?;
        let path = fs::canonicalize(&raw)?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_zip(path: &Path, entries: &[(&str, &[u8])]) -> Result<(), Box<dyn std::error::Error>> {
    let file = File::create(path)?;
    let mut writer = ZipWriter::new(file);
    let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
    for (name, data) in entries {
        writer.start_file(*name, opts)?;
        writer.write_all(data)?;
    }
    writer.finish()?;
    Ok(())
}

fn write_exec_script(path: &Path, script: &str) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(path, script)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o755))?;
    Ok(())
}

fn md5_hex(data: &[u8]) -> String {
    let digest = Md5::digest(data);
    let mut out = String::with_capacity(32);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[test]
fn embedded_h2c_presets_seed_without_clobber_and_match_compatible_printers()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(!EMBEDDED_H2C_MACHINE_PRESET.trim().is_empty());
    assert!(!EMBEDDED_H2C_PROCESS_PRESET.trim().is_empty());
    assert!(!EMBEDDED_H2C_FILAMENT_PRESET.trim().is_empty());

    let tmp = TempDirGuard::new("seed")?;
    let profiles_root = tmp.path().join("profiles/h2c");
    let seeded = seed_h2c_presets(&profiles_root)?;

    let machine = load_preset(&seeded.machine)?;
    assert_eq!(machine.kind, PresetKind::Machine);
    assert_eq!(machine.name, "OwO H2C 0.4 nozzle");

    let process = load_preset(&seeded.process)?;
    assert_eq!(process.kind, PresetKind::Process);
    let process_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&seeded.process)?)?;
    let process_compat = process_json["compatible_printers"]
        .as_array()
        .ok_or("process compatible_printers missing")?;
    assert!(
        process_compat
            .iter()
            .any(|v| v.as_str() == Some("OwO H2C 0.4 nozzle")),
        "process preset must be compatible with OwO H2C 0.4 nozzle"
    );
    assert_eq!(
        process_json["curr_bed_type"].as_str(),
        Some("Textured PEI Plate"),
        "H2C starter process preset must default to Textured PEI Plate"
    );

    let filament = load_preset(&seeded.filament)?;
    assert_eq!(filament.kind, PresetKind::Filament);
    let filament_json: serde_json::Value =
        serde_json::from_slice(&fs::read(&seeded.filament)?)?;
    let filament_compat = filament_json["compatible_printers"]
        .as_array()
        .ok_or("filament compatible_printers missing")?;
    assert!(
        filament_compat
            .iter()
            .any(|v| v.as_str() == Some("OwO H2C 0.4 nozzle")),
        "filament preset must be compatible with OwO H2C 0.4 nozzle"
    );

    let checked = check_presets(
        &[seeded.machine.clone(), seeded.process.clone()],
        std::slice::from_ref(&seeded.filament),
        Some(tmp.path()),
    )?;
    assert_eq!(checked.settings_files.len(), 2);
    assert_eq!(checked.filament_files.len(), 1);

    // User customization must never be overwritten on re-seed.
    let custom_filament = r##"{"type":"filament","name":"Custom PLA","filament_colour":["#FF0000"]}"##;
    fs::write(&seeded.filament, custom_filament)?;
    let reseeded = seed_h2c_presets(&profiles_root)?;
    assert_eq!(fs::read_to_string(&reseeded.filament)?, custom_filament);

    Ok(())
}

#[test]
fn flatten_presets_errors_on_missing_parent_or_include()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("flatten")?;
    let app_bin = tmp
        .path()
        .join("BambuStudio.app/Contents/MacOS/BambuStudio");
    write_exec_script(&app_bin, "#!/bin/sh\nexit 0\n")?;
    let bbl_machine = tmp
        .path()
        .join("BambuStudio.app/Contents/Resources/profiles/BBL/machine");
    fs::create_dir_all(&bbl_machine)?;
    fs::write(
        bbl_machine.join("Existing Parent.json"),
        r#"{"type":"machine","name":"Existing Parent","printer_model":"Bambu Lab H2C"}"#,
    )?;

    let staging = tmp.path().join("stage");
    fs::create_dir_all(&staging)?;

    // Missing `inherits` parent must return an error, not silently return the stub.
    let missing_parent = tmp.path().join("missing-parent.json");
    fs::write(
        &missing_parent,
        r#"{"type":"machine","name":"Child","inherits":"Missing Parent"}"#,
    )?;
    let err = flatten_presets_for_bundle(&app_bin, &[missing_parent], &[], &staging);
    assert!(
        matches!(err, Err(SlicerError::InvalidArgument { field: "presets", .. })),
        "expected InvalidArgument on missing parent, got: {err:?}"
    );

    // Missing `include` template must also return an error.
    let missing_include = tmp.path().join("missing-include.json");
    fs::write(
        &missing_include,
        r#"{"type":"machine","name":"ChildInc","inherits":"Existing Parent","include":["missing_inc"]}"#,
    )?;
    let err = flatten_presets_for_bundle(&app_bin, &[missing_include], &[], &staging);
    assert!(
        matches!(err, Err(SlicerError::InvalidArgument { field: "presets", .. })),
        "expected InvalidArgument on missing include, got: {err:?}"
    );

    // Existing parent flattens cleanly into staging_dir.
    let valid_child = tmp.path().join("valid-child.json");
    fs::write(
        &valid_child,
        r#"{"type":"machine","name":"Valid Child","inherits":"Existing Parent"}"#,
    )?;
    let (settings, filaments) =
        flatten_presets_for_bundle(&app_bin, &[valid_child], &[], &staging)?;
    assert_eq!(settings.len(), 1);
    assert!(filaments.is_empty());
    let flat_json: serde_json::Value = serde_json::from_slice(&fs::read(&settings[0])?)?;
    assert_eq!(flat_json["printer_model"], "Bambu Lab H2C");
    assert_eq!(flat_json["name"], "Valid Child");

    Ok(())
}

#[test]
fn discover_slicer_falls_back_from_orca_to_bambustudio()
-> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("discover")?;
    let sys_apps = tmp.path().join("Applications");
    let user_apps = tmp.path().join("UserApplications");
    fs::create_dir_all(&sys_apps)?;
    fs::create_dir_all(&user_apps)?;

    let bambu_bin = sys_apps.join("BambuStudio.app/Contents/MacOS/BambuStudio");
    write_exec_script(&bambu_bin, "#!/bin/sh\necho BambuStudio-02.09.02.62\n")?;

    // OrcaSlicer requested while absent -> clean fallback to BambuStudio.
    let found_from_orca = discover_slicer_with(
        SlicerKind::OrcaSlicer,
        None,
        None,
        &sys_apps,
        Some(&user_apps),
    )?;
    assert_eq!(found_from_orca.kind, SlicerKind::BambuStudio);
    assert_eq!(found_from_orca.path, fs::canonicalize(&bambu_bin)?);

    // Auto mode also finds BambuStudio.
    let found_auto =
        discover_slicer_with(SlicerKind::Auto, None, None, &sys_apps, Some(&user_apps))?;
    assert_eq!(found_auto.kind, SlicerKind::BambuStudio);

    // If OrcaSlicer is installed (even in user_apps), OrcaSlicer is preferred.
    let orca_bin = user_apps.join("OrcaSlicer.app/Contents/MacOS/OrcaSlicer");
    write_exec_script(&orca_bin, "#!/bin/sh\necho OrcaSlicer-2.3.0\n")?;
    let found_orca = discover_slicer_with(
        SlicerKind::OrcaSlicer,
        None,
        None,
        &sys_apps,
        Some(&user_apps),
    )?;
    assert_eq!(found_orca.kind, SlicerKind::OrcaSlicer);
    assert_eq!(found_orca.path, fs::canonicalize(&orca_bin)?);

    Ok(())
}

#[test]
fn argv_builder_omits_curr_bed_type_for_bambustudio_and_keeps_for_orca()
-> Result<(), Box<dyn std::error::Error>> {
    let mut req = SliceRequest::new(
        vec![PathBuf::from("/private/tmp/model.stl")],
        PathBuf::from("/private/tmp/out.gcode.3mf"),
    );
    req.bed_type = Some(BedType::TexturedPeiPlate);

    let orca_argv = ArgvBuilder::from_slice_request_for_kind(
        &req,
        SlicerKind::OrcaSlicer,
        PathBuf::from("/private/tmp/stage"),
        "sliced.gcode.3mf".to_owned(),
    )
    .build()?;
    let orca_strs: Vec<String> = orca_argv
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert!(orca_strs.iter().any(|a| a == "--curr-bed-type"));
    assert!(orca_strs.iter().any(|a| a == "Textured PEI Plate"));

    let bambu_argv = ArgvBuilder::from_slice_request_for_kind(
        &req,
        SlicerKind::BambuStudio,
        PathBuf::from("/private/tmp/stage"),
        "sliced.gcode.3mf".to_owned(),
    )
    .build()?;
    let bambu_strs: Vec<String> = bambu_argv
        .iter()
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    assert!(
        !bambu_strs.iter().any(|a| a == "--curr-bed-type"),
        "BambuStudio argv must omit unsupported --curr-bed-type: {bambu_strs:?}"
    );
    assert!(!bambu_strs.iter().any(|a| a == "Textured PEI Plate"));

    // Invalid custom bed type is still validated even on BambuStudio.
    req.bed_type = Some(BedType::Custom("-injected".to_owned()));
    let bad = ArgvBuilder::from_slice_request_for_kind(
        &req,
        SlicerKind::BambuStudio,
        PathBuf::from("/private/tmp/stage"),
        "sliced.gcode.3mf".to_owned(),
    )
    .build();
    assert!(matches!(
        bad,
        Err(SlicerError::InvalidArgument {
            field: "curr_bed_type",
            ..
        })
    ));

    Ok(())
}

#[test]
fn canonical_tmp_output_paths_unique_filenames_and_check_presets_in_slice()
-> Result<(), Box<dyn std::error::Error>> {
    // macOS `/tmp` is a symlink to `/private/tmp`; canonicalize_output_path must resolve it cleanly.
    let tmp_candidate = PathBuf::from(format!(
        "/tmp/owo-print-v2-canon-{}-{}.gcode.3mf",
        std::process::id(),
        TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let canonical = canonicalize_output_path(&tmp_candidate)?;
    assert_eq!(canonical.parent(), Some(fs::canonicalize("/tmp")?.as_path()));

    let tmp = TempDirGuard::new("unique")?;
    let p1 = unique_slice_output_path(tmp.path(), "3DBenchy")?;
    let p2 = unique_slice_output_path(tmp.path(), "3DBenchy")?;
    assert_ne!(p1, p2);
    assert!(p1.to_string_lossy().ends_with(".gcode.3mf"));
    assert!(p2.to_string_lossy().ends_with(".gcode.3mf"));

    // CliSlicerBackend::slice must call check_presets() and reject forbidden post_process scripts
    // before ever executing the slicer binary.
    let fake_slicer = tmp.path().join("fake-slicer.sh");
    write_exec_script(&fake_slicer, "#!/bin/sh\nexit 99\n")?;
    let backend = CliSlicerBackend::new(SlicerBinary {
        kind: SlicerKind::BambuStudio,
        path: fake_slicer,
    })
    .with_staging_root(tmp.path().to_path_buf());

    let model = tmp.path().join("part.stl");
    fs::write(&model, b"solid x\nendsolid x\n")?;
    let bad_preset = tmp.path().join("evil-process.json");
    fs::write(
        &bad_preset,
        r#"{"type":"process","name":"Evil","post_process":"/bin/sh -c evil"}"#,
    )?;

    let mut req = SliceRequest::with_unique_output_in(vec![model], tmp.path())?;
    req.settings_files = vec![bad_preset];
    let err = backend.slice(&req);
    assert!(
        matches!(err, Err(SlicerError::InvalidArgument { field: "presets", .. })),
        "expected check_presets rejection before spawning slicer, got: {err:?}"
    );

    Ok(())
}

#[test]
fn rejects_unsliced_3mf_and_scans_plate_gcode_safety() -> Result<(), Box<dyn std::error::Error>> {
    let tmp = TempDirGuard::new("inspect")?;

    // 1. Unsliced .3mf (no Metadata/slice_info.config -> plates: [])
    let unsliced = tmp.path().join("unsliced.3mf");
    write_zip(
        &unsliced,
        &[("3D/3dmodel.model", b"<model><resources/><build/></model>")],
    )?;
    let res = inspect_3mf_with_options(
        &unsliced,
        &InspectOptions {
            require_sliced: true,
            ..InspectOptions::default()
        },
    );
    assert!(
        matches!(res, Err(InspectError::MalformedMetadata { .. })),
        "expected unsliced .3mf rejection, got: {res:?}"
    );

    // 2. Malformed sliced .3mf (slice_info.config declares plate 1, but plate_1.gcode is missing)
    let missing_gcode = tmp.path().join("missing-gcode.3mf");
    let slice_info = br#"<?xml version="1.0" encoding="UTF-8"?>
<config>
  <plate>
    <metadata key="index" value="1"/>
  </plate>
</config>"#;
    write_zip(&missing_gcode, &[("Metadata/slice_info.config", slice_info)])?;
    let res = inspect_3mf_with_options(
        &missing_gcode,
        &InspectOptions {
            require_sliced: true,
            ..InspectOptions::default()
        },
    );
    assert!(
        matches!(res, Err(InspectError::MalformedMetadata { .. })),
        "expected missing plate G-code rejection, got: {res:?}"
    );

    // 3. CliSlicerBackend::slice rejects unsliced output and does not write destination file.
    let mock_unsliced_slicer = tmp.path().join("mock-unsliced.sh");
    let script = format!(
        "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    --outputdir) OUTDIR=\"$2\"; shift 2 ;;\n    --export-3mf) OUTFILE=\"$2\"; shift 2 ;;\n    *) shift ;;\n  esac\ndone\ncp '{}' \"$OUTDIR/$OUTFILE\"\n",
        unsliced.display()
    );
    write_exec_script(&mock_unsliced_slicer, &script)?;
    let backend = CliSlicerBackend::new(SlicerBinary {
        kind: SlicerKind::BambuStudio,
        path: mock_unsliced_slicer,
    })
    .with_staging_root(tmp.path().to_path_buf());
    let model = tmp.path().join("cube.stl");
    fs::write(&model, b"solid c\nendsolid c\n")?;
    let req = SliceRequest::with_unique_output_in(vec![model], tmp.path())?;
    let out_path = req.output_path.clone();
    let slice_res = backend.slice(&req);
    assert!(
        matches!(slice_res, Err(SlicerError::Inspect(InspectError::MalformedMetadata { .. }))),
        "expected slice() to reject unsliced .3mf, got: {slice_res:?}"
    );
    assert!(!out_path.exists(), "rejected unsliced .3mf must not be moved to output_path");

    // 4. G-code safety report: peak temperatures & forbidden commands
    let risky_gcode = concat!(
        "; header\n",
        "M1002 gcode_claim_action : 2\n",
        "M201 X10000 Y10000\n",
        "M104 S235 T0 ; nozzle warm\n",
        "M109 S245 ; peak nozzle\n",
        "M140 S65\n",
        "M141 S45\n",
        "M303 S200 ; forbidden PID autotune\n",
        "M3 S255 (forbidden laser)\n",
        "G1 X10 Y10 E1.0\n",
    );
    let md5 = md5_hex(risky_gcode.as_bytes());
    let sliced = tmp.path().join("risky.gcode.3mf");
    write_zip(
        &sliced,
        &[
            ("Metadata/slice_info.config", slice_info),
            ("Metadata/plate_1.gcode", risky_gcode.as_bytes()),
            ("Metadata/plate_1.gcode.md5", md5.as_bytes()),
        ],
    )?;

    let report = inspect_plate_gcode_safety(&sliced, 1, SLICE_GCODE_FORBIDDEN_COMMANDS)?;
    assert_eq!(report.peak_nozzle_temp_c, Some(245.0));
    assert_eq!(report.peak_bed_temp_c, Some(65.0));
    assert_eq!(report.peak_chamber_temp_c, Some(45.0));
    let hit_cmds: Vec<&str> = report
        .forbidden_commands
        .iter()
        .map(|h| h.command.as_str())
        .collect();
    assert_eq!(hit_cmds, vec!["M303", "M3"]);

    let h2c_caps = TempCaps::for_model(&PrinterModel::H2C);
    assert!(report.validate_against(&h2c_caps).is_err());

    // Excess temperature detection against H2C TempCaps (350/120/65 C), including Marlin checksums
    // and multi-command smuggling lines (e.g. `G28 M303 S200` / `G1 X0 M104 S360*42`).
    let overtemp = scan_gcode_safety(
        1,
        "N10 G1 X0 M104 S360*42\nG28 M303 S200\nM140 S60\n",
        SLICE_GCODE_FORBIDDEN_COMMANDS,
    );
    assert_eq!(overtemp.peak_nozzle_temp_c, Some(360.0));
    assert_eq!(overtemp.forbidden_commands.len(), 1);
    assert_eq!(overtemp.forbidden_commands[0].command, "M303");
    assert!(overtemp.validate_against(&h2c_caps).is_err());

    let safe = scan_gcode_safety(
        1,
        "M1002 gcode_claim_action : 2\nM104 S220\nM140 S55\nM141 S35\nG1 X10 Y10\n",
        SLICE_GCODE_FORBIDDEN_COMMANDS,
    );
    safe.validate_against(&h2c_caps)?;

    Ok(())
}

#[test]
fn bambustudio_slices_real_calibration_benchy_twice_consecutively()
-> Result<(), Box<dyn std::error::Error>> {
    let binary = match discover_slicer(SlicerKind::BambuStudio, None) {
        Ok(bin) => bin,
        Err(SlicerError::BinaryNotFound { .. }) => {
            eprintln!("skipping live BambuStudio test: BambuStudio.app not installed");
            return Ok(());
        }
        Err(err) => return Err(Box::new(err)),
    };

    let tmp = TempDirGuard::new("live-bambu")?;
    let staging_root = tmp.path().join("stage");
    fs::create_dir_all(&staging_root)?;
    fs::set_permissions(&staging_root, fs::Permissions::from_mode(0o700))?;

    let output_dir = tmp.path().join("out");
    fs::create_dir_all(&output_dir)?;

    let seeded = seed_h2c_presets(&tmp.path().join("profiles/h2c"))?;
    let benchy_stl = Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/3DBenchy.stl");
    let repo_result_json = Path::new(env!("CARGO_MANIFEST_DIR")).join("result.json");
    assert!(
        !repo_result_json.exists(),
        "repo root must start without stray result.json"
    );

    let backend = CliSlicerBackend::new(binary).with_staging_root(staging_root);
    let probe = backend.probe()?;
    assert_eq!(probe.kind, SlicerKind::BambuStudio);
    assert!(!probe.version.is_empty());

    let model_info = backend.inspect_model(&benchy_stl)?;
    assert_eq!(
        model_info.manifold,
        Some(true),
        "calibration benchy STL must be manifold: {}",
        model_info.raw_output
    );
    let bbox = model_info
        .bounding_box_mm
        .ok_or("BambuStudio --info did not report bounding box")?;
    assert!(bbox[0] >= 50.0 && bbox[0] <= 70.0, "unexpected X bbox: {bbox:?}");
    assert!(bbox[1] >= 25.0 && bbox[1] <= 40.0, "unexpected Y bbox: {bbox:?}");
    assert!(bbox[2] >= 40.0 && bbox[2] <= 55.0, "unexpected Z bbox: {bbox:?}");

    let h2c_caps = TempCaps::for_model(&PrinterModel::H2C);
    let mut outputs = Vec::new();
    for _ in 0..2 {
        let mut req = SliceRequest::with_unique_output_in(vec![benchy_stl.clone()], &output_dir)?;
        req.settings_files = vec![seeded.machine.clone(), seeded.process.clone()];
        req.filament_files = vec![seeded.filament.clone()];
        req.bed_type = Some(BedType::TexturedPeiPlate);
        req.arrange = Some(true);
        req.orient = Some(false);
        req.verify_md5 = true;

        let out = backend.slice(&req)?;
        assert_eq!(out.slicer_kind, SlicerKind::BambuStudio);
        assert!(out.output_path.is_file());
        assert!(
            !out.manifest.plates.is_empty(),
            "sliced archive must have at least one plate"
        );
        assert_eq!(
            out.manifest
                .project_settings
                .as_ref()
                .and_then(|s| s.curr_bed_type.as_deref()),
            Some("Textured PEI Plate"),
            "live BambuStudio slice must honor curr_bed_type from starter H2C process preset"
        );
        let plate = &out.manifest.plates[0];
        assert!(plate.gcode_md5_verified, "plate G-code MD5 must verify");
        assert!(
            plate.weight_grams.is_some_and(|g| g > 0.0),
            "plate must report positive filament weight: {plate:?}"
        );
        assert!(
            plate.prediction_secs.is_some_and(|s| s > 0),
            "plate must report positive print time: {plate:?}"
        );

        let safety =
            inspect_plate_gcode_safety(&out.output_path, plate.index, SLICE_GCODE_FORBIDDEN_COMMANDS)?;
        assert!(safety.lines_scanned > 100);
        assert!(
            safety.peak_nozzle_temp_c.is_some_and(|t| (180.0..=260.0).contains(&t)),
            "unexpected PLA peak nozzle temp: {safety:?}"
        );
        safety.validate_against(&h2c_caps)?;
        outputs.push(out.output_path);
    }

    assert_ne!(outputs[0], outputs[1], "consecutive slices must produce distinct paths");
    assert!(
        !repo_result_json.exists(),
        "BambuStudio must never drop result.json into repo root"
    );

    Ok(())
}
