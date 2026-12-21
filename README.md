# OwO Print v2

100% local, LAN-only Bambu Lab H2C 3D printer control, headless slicing (`OrcaSlicer` / `BambuStudio` CLI), and Apple Silicon VideoToolbox camera streaming for **OwO v2** (`aarch64-apple-darwin`).

## Security Invariants

- **LAN-only fail-closed**: Only RFC 1918 (`10/8`, `172.16/12`, `192.168/16`) and IPv4 link-local (`169.254/16`, excluding cloud metadata) literals are permitted.
- **No secrets in config**: `~/.owo/products/print/config.toml` rejects unknown fields (`#[serde(deny_unknown_fields)]`). Printer Access Codes live strictly in macOS Keychain (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`).
- **Physical safety**: H2C temperature ceilings (350 / 120 / 65 °C) and a fail-closed G-code filter block dangerous commands.

## Build & Test

```bash
cargo test
```
