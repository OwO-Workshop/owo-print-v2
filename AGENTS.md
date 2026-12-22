# OwO Print v2 (`owo-print-v2`)

Follow workspace rules in `../AGENTS.md` and the OwO Harness rules.

## Crate Layout

Single crate `owo-printd` (`src/lib.rs` + `src/bin/owo-printd.rs`):
- `core`: LAN firewall guard (`LanGuard`), Keychain credentials (`AccessCode`, `MacOsKeychainStore`), physical safety (`TempCaps`, `GcodeFilter`), H2C domain/telemetry types, config (`~/.owo/products/print/config.toml`), and `PrinterBackend` trait.
- `bambu`: Bambu Lab H2C LAN protocol — MQTT-over-TLS (`:8883`), Implicit FTPS (`:990`) with `vsftpd` session reuse, RTSPS (`:322`) + VideoToolbox `ffmpeg` decode (JPEG snapshot and raw RGBA8 for `ShmRegion`), and pinned/TOFU TLS verification.
- `slicer`: Headless `OrcaSlicer`/`BambuStudio` CLI runner, hardened `.3mf` inspector, H2C starter presets (`profiles/h2c/`), Vortek/AMS slot planner, and color-to-AMS tray matcher (`match_tray_by_color`).

## Hard Rules

- Never use `unwrap()`, `expect()`, `panic!()`, `todo!()`, `unimplemented!()`, or `dbg!()`.
- Never allow non-LAN IPs, DNS hostnames, or secrets in TOML config.
- Keep `cargo test` passing with zero compiler or clippy warnings.

## Ticket runbook

- Merge level: Free rein. Agents may merge after reviews and checks pass (`RULE-013`).
- Deploy: no deploy. Merging to `main` ships nothing on its own; releases are bottled separately via `OwO-Workshop/homebrew-owo`.
- Merge deploys: no.
- Autonomous deploy: no.
- Deploy window and freeze: none.
