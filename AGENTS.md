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
- Never commit personal/machine paths (`ADR-0002`).
- Keep `cargo test`, `cargo test --features test-loopback`, and `cargo clippy --all-targets -- -D warnings` passing with zero warnings.

## Test Tiers (Tiers 1–5)

| Tier | Scope | Command |
|------|-------|---------|
| Tier 1 (Unit) | Pure unit tests (`LanGuard`, `TempCaps`, `GcodeFilter`, H2C telemetry/Vortek, `.3mf` inspector, `OWOR` codec, daemon framing) | `cargo test --lib` |
| Tier 2 (Integration) | Slicer presets, pre-upload safety gates, CLI onboarding/`--doctor`, SHM handoffs, daemon reconnect/`SIGTERM`/offline dispatch, manifest schema | `cargo test --tests` |
| Tier 3 (Sim / Loopback) | Local TLS loopback MQTT (`:8883`), FTPS (`:990`), and RTSPS (`:322`) keep-alive/stall/teardown fault simulations | `cargo test --features test-loopback` |
| Tier 4 (Agent Fuzzing, `PROG-008`) | Unscripted adversarial probing via Agent Entry Points before release (saved malformed-input regressions live in `tests/owod_conformance.rs`) | Run `agent-fuzzing` skill against Agent Entry Points |
| Tier 5 (Control Parity, `PROG-104`) | Hermetic real `owod` (`--data-dir`, `OWO_LAUNCHCTL=forbid`, `OWO_APP_BUNDLE_DIRS=""`) + real `owo-printd` + `owo` CLI + `owo mcp` + live `StateTable` + `stream.open` (`SCM_RIGHTS` `OWOR` SHM) + outage fail-closed | `OWO_REQUIRE_OWOD_CONFORMANCE=1 cargo test --test owod_conformance -- --nocapture` |

Binary resolution and scope limits for `tests/owod_conformance.rs` (no hardcoded paths):
- Override explicitly with `OWOD_BIN` and/or `OWO_BIN` (invalid explicit paths fail closed), otherwise auto-discovers paired `owod`/`owo` in sibling `owo-core-v2`/`owo-core` `target/{debug,release}`, `${OWO_HOME}` / `${HOME}/.owo/global/releases/current/bin`, or `PATH`.
- Set `OWO_REQUIRE_OWOD_CONFORMANCE=1` to fail closed if `owod`/`owo` binaries are missing (recommended locally; unset skips gracefully on bare CI hosts).
- **Control Parity scope limits (`PROG-104`):** `SurfaceSpec { surface: "print", path: "view" }` is verified as registered (`declared-only` in this crate; UI rendering lives in companion app); live Bambu LAN hardware and Pillar 5 approval UI prompts are outside this crate's CI harness.

## Agent Entry Points (`PROG-010`)

- **Health (`--doctor`, read-only JSON):** `owo-printd --doctor --json [--socket <path>] [--config <path>]`
- **Onboarding (secret-safe stdin/env):** `owo-printd onboard --id <id> --ip <lan-ipv4> --serial <serial> [--access-code-stdin | --access-code-env <VAR>]`
- **Control Plane Discovery:** `owo --discover print`
- **Live `StateTable` Read:** `owo --state print print.status`
- **CLI Action Dispatch:** `owo print <action> [--key value | --json '{...}']` (13 lean tools: `list_printers`, `get_status`, `get_camera_frame`, `list_models`, `list_profiles`, `slice`, `start_job`, `pause_job`, `resume_job`, `cancel_job`, `set_temperatures`, `set_speed`, `control_aux`)
- **MCP Tool Catalog & Stdio Server:** `owo mcp --list-tools` and `owo mcp` (`owo_print_<action>` tools; `read_only` vs `write` vs `physical` risk tiers)

## Ticket runbook

- Merge level: Free rein. Agents may merge after reviews and checks pass (`RULE-013`).
- Deploy: no deploy. Merging to `main` ships nothing on its own; releases are bottled separately via `OwO-Workshop/homebrew-owo`.
- Merge deploys: no.
- Autonomous deploy: no.
- Deploy window and freeze: none.
