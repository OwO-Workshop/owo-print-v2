#!/usr/bin/env bash
# Assemble, sign (unified Apple Dev/Prod Designated Requirement), and verify OwO Print.app.
#
# Enforces:
#   - Minimal LSUIElement .app bundle layout with zero symlinks and 0755/0644 permissions.
#   - Info.plist validation (CFBundleIdentifier=dev.owo.printd, LSUIElement=true,
#     non-empty NSLocalNetworkUsageDescription, plutil -lint).
#   - owo-component.json validation (bundle_name, executable_rel, associated_bundle_identifiers).
#   - Unified Apple Dev <-> Prod Designated Requirement binding both Developer ID Application
#     (6.2.6/6.1.13) and Apple Development (6.2.1/6.1.2) to X.509 certificate leaf[subject.OU]
#     (never trusting Apple Development CN parentheticals as Team ID).
#   - Zero silent fallback to ad-hoc "-" signing (requires --allow-adhoc explicitly).
#   - --sign strictly BEFORE --options runtime (macOS 15.7 codesign(1) requirement).
#   - Post-sign verification via `codesign --verify --deep --strict -v`, Identifier, runtime,
#     and quote/comment-aware Designated Requirement OU verification.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANIFEST_PATH="$ROOT_DIR/owo-component.json"
PLIST_TEMPLATE="$ROOT_DIR/packaging/Info.plist"
CANONICAL_BUNDLE_ID="dev.owo.printd"

MODE="package"
OUT_DIR=""
BINARY_PATH=""
VERSION_OVERRIDE=""
BUNDLE_VERSION_OVERRIDE=""
SIGN_MODE="auto"
ALLOW_ADHOC=0
DRY_RUN_SIGN=0
USE_TIMESTAMP=0
EXPLICIT_IDENTITY=""
EXPLICIT_TEAM_ID="${OWO_TEAM_ID:-}"
CODESIGN_SCRIPT="${OWO_CODESIGN_SCRIPT:-}"

usage() {
  cat <<'EOF'
Usage: scripts/package-app.sh [OPTIONS]

Modes:
  --check                      Stage OwO Print.app in a temp dir and validate layout, plist, and manifest
  --out <dir>                  Assemble OwO Print.app into <dir>

Options:
  --binary <path>              Executable owo-printd Mach-O binary (default in --out: target/release/owo-printd)
  --version <ver>              Override CFBundleShortVersionString & manifest version
  --bundle-version <ver>       Override CFBundleVersion (defaults to --version)
  --sign                       Sign the bundle (default for --out; opt-in for --check)
  --no-sign                    Skip signing (default for --check)
  --allow-adhoc                Allow ad-hoc "-" signing when no Apple cert is available (CI/local smoke tests only)
  --identity <id>              Explicit signing identity (CN or 40-char SHA-1)
  --team-id <team>             Explicit 10-char Apple Team ID (subject.OU)
  --timestamp                  Use Apple secure timestamp server (default: --timestamp=none for offline dev)
  --dry-run-sign               Resolve identity/Team ID/DR and print codesign command without signing
  --codesign-script <path>     Explicit path to OwO codesign-owo.sh helper
  -h, --help                   Show this help message
EOF
}

die() {
  echo "package-app.sh: error: $1" >&2
  exit "${2:-1}"
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --check)
      MODE="check"
      shift
      ;;
    --out)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "--out requires a directory path" 2
      OUT_DIR="$2"
      shift 2
      ;;
    --binary)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "--binary requires a file path" 2
      BINARY_PATH="$2"
      shift 2
      ;;
    --version)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "--version requires a version string" 2
      VERSION_OVERRIDE="$2"
      shift 2
      ;;
    --bundle-version)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "--bundle-version requires a version string" 2
      BUNDLE_VERSION_OVERRIDE="$2"
      shift 2
      ;;
    --sign)
      SIGN_MODE="sign"
      shift
      ;;
    --no-sign)
      SIGN_MODE="no-sign"
      shift
      ;;
    --allow-adhoc)
      ALLOW_ADHOC=1
      shift
      ;;
    --identity)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "--identity requires a value" 2
      EXPLICIT_IDENTITY="$2"
      shift 2
      ;;
    --team-id)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "--team-id requires a 10-char Team ID" 2
      EXPLICIT_TEAM_ID="$2"
      shift 2
      ;;
    --timestamp)
      USE_TIMESTAMP=1
      shift
      ;;
    --dry-run-sign)
      DRY_RUN_SIGN=1
      if [ "$SIGN_MODE" = "auto" ]; then
        SIGN_MODE="sign"
      fi
      shift
      ;;
    --codesign-script)
      [ "$#" -ge 2 ] && [ -n "$2" ] || die "--codesign-script requires a file path" 2
      CODESIGN_SCRIPT="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option '$1'" 2
      ;;
  esac
done

TMP_DIR=""
cleanup() {
  if [ -n "$TMP_DIR" ] && [ -d "$TMP_DIR" ]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

if [ "$MODE" = "check" ]; then
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/owo-print-app-check.XXXXXX")"
  OUT_DIR="$TMP_DIR"
  if [ "$SIGN_MODE" = "auto" ]; then
    SIGN_MODE="no-sign"
  fi
else
  [ -n "$OUT_DIR" ] || die "pass --check or --out <dir>" 2
  if [ "$SIGN_MODE" = "auto" ]; then
    SIGN_MODE="sign"
  fi
  if [ -z "$BINARY_PATH" ]; then
    BINARY_PATH="$ROOT_DIR/target/release/owo-printd"
  fi
fi

if [ -n "$EXPLICIT_TEAM_ID" ]; then
  EXPLICIT_TEAM_ID="$(printf '%s' "$EXPLICIT_TEAM_ID" | tr '[:lower:]' '[:upper:]')"
  if [[ ! "$EXPLICIT_TEAM_ID" =~ ^[A-Z0-9]{10}$ ]]; then
    die "invalid Team ID '$EXPLICIT_TEAM_ID' (expected 10 alphanumeric characters)" 2
  fi
fi
if [ -n "$CODESIGN_SCRIPT" ] && [ ! -f "$CODESIGN_SCRIPT" ]; then
  die "codesign helper not found: $CODESIGN_SCRIPT" 1
fi

command -v python3 >/dev/null 2>&1 || die "python3 is required" 1

# Step 1: Assemble and structurally validate OwO Print.app.
APP_DIR="$(
  python3 - "$ROOT_DIR" "$MANIFEST_PATH" "$PLIST_TEMPLATE" "$OUT_DIR" "$BINARY_PATH" \
    "$VERSION_OVERRIDE" "$BUNDLE_VERSION_OVERRIDE" "$MODE" "$SIGN_MODE" <<'PY'
import copy
import json
import os
import plistlib
import shutil
import stat
import subprocess
import sys
from pathlib import Path

root_dir = Path(sys.argv[1])
manifest_path = Path(sys.argv[2])
plist_template = Path(sys.argv[3])
out_dir = Path(sys.argv[4])
binary_arg = sys.argv[5]
version_arg = sys.argv[6]
bundle_version_arg = sys.argv[7]
mode = sys.argv[8]
sign_mode = sys.argv[9]

if not manifest_path.is_file():
    raise SystemExit(f"missing manifest: {manifest_path}")
if not plist_template.is_file():
    raise SystemExit(f"missing Info.plist template: {plist_template}")

with manifest_path.open("r", encoding="utf-8") as fh:
    manifest = json.load(fh)

if manifest.get("schema_version") != 2 or manifest.get("service_id") != "print":
    raise SystemExit(f"invalid print manifest: {manifest_path}")

bundle_name = manifest.get("bundle_name") or manifest.get("launch", {}).get("bundle_name")
if bundle_name != "OwO Print.app":
    raise SystemExit(f"expected bundle_name 'OwO Print.app', got {bundle_name!r}")

exec_rel = manifest.get("executable_rel") or manifest.get("launch", {}).get("executable_rel")
if exec_rel != "Contents/MacOS/owo-printd":
    raise SystemExit(f"expected executable_rel 'Contents/MacOS/owo-printd', got {exec_rel!r}")

launch = manifest.get("launch", {})
assoc = launch.get("associated_bundle_identifiers")
if assoc != ["dev.owo.printd"]:
    raise SystemExit(
        f"launch.associated_bundle_identifiers must be ['dev.owo.printd'], got {assoc!r}"
    )

version = version_arg or manifest.get("version") or "2.0.0"
if not isinstance(version, str) or not version.strip() or any(ch.isspace() for ch in version):
    raise SystemExit(f"invalid version string: {version!r}")
bundle_version = bundle_version_arg or version
if (
    not isinstance(bundle_version, str)
    or not bundle_version.strip()
    or any(ch.isspace() for ch in bundle_version)
):
    raise SystemExit(f"invalid bundle version string: {bundle_version!r}")

exec_name = Path(exec_rel).name
bundle_id = launch.get("label", "dev.owo.printd")
if bundle_id != "dev.owo.printd":
    raise SystemExit(f"expected launch.label 'dev.owo.printd', got {bundle_id!r}")

app_dir = out_dir / bundle_name
contents_dir = app_dir / "Contents"
macos_dir = contents_dir / "MacOS"
resources_dir = contents_dir / "Resources"

if binary_arg:
    src_bin = Path(binary_arg)
    if not src_bin.is_file():
        raise SystemExit(f"binary not found: {src_bin}")
    if app_dir.exists():
        resolved_app = app_dir.resolve()
        resolved_bin = src_bin.resolve()
        if resolved_bin == resolved_app or resolved_app in resolved_bin.parents:
            raise SystemExit(f"--binary cannot reside inside output bundle: {src_bin}")
elif mode != "check":
    raise SystemExit("missing executable binary path")

with plist_template.open("rb") as fh:
    plist_data = plistlib.load(fh)

plist_data["CFBundleShortVersionString"] = version
plist_data["CFBundleVersion"] = bundle_version

if plist_data.get("CFBundleIdentifier") != "dev.owo.printd":
    raise SystemExit("Info.plist CFBundleIdentifier mismatch")
if plist_data.get("CFBundleExecutable") != "owo-printd":
    raise SystemExit("Info.plist CFBundleExecutable mismatch")
if plist_data.get("CFBundleName") != "OwO Print":
    raise SystemExit("Info.plist CFBundleName mismatch")
if plist_data.get("CFBundlePackageType") != "APPL":
    raise SystemExit("Info.plist CFBundlePackageType mismatch")
if plist_data.get("LSUIElement") is not True:
    raise SystemExit("Info.plist must set LSUIElement = true")
usage_desc = plist_data.get("NSLocalNetworkUsageDescription")
if not isinstance(usage_desc, str) or not usage_desc.strip():
    raise SystemExit("Info.plist must declare non-empty NSLocalNetworkUsageDescription")

if app_dir.exists():
    shutil.rmtree(app_dir)
macos_dir.mkdir(parents=True, exist_ok=True)
resources_dir.mkdir(parents=True, exist_ok=True)

plist_path = contents_dir / "Info.plist"
with plist_path.open("wb") as fh:
    plistlib.dump(plist_data, fh, fmt=plistlib.FMT_XML, sort_keys=True)

dest_bin = macos_dir / exec_name
if binary_arg:
    # Copy file bytes only (avoid chflags/xattr errors on SIP-protected binaries).
    shutil.copyfile(src_bin, dest_bin)
elif sys.platform == "darwin" and sign_mode == "sign" and Path("/usr/bin/true").is_file():
    # Copy a minimal system Mach-O binary so codesign verification works in --check --sign.
    shutil.copyfile("/usr/bin/true", dest_bin)
else:
    dest_bin.write_text("#!/bin/sh\nexec owo-printd \"$@\"\n", encoding="utf-8")

bundle_manifest = copy.deepcopy(manifest)
bundle_manifest["version"] = version
dest_manifest = resources_dir / "owo-component.json"
dest_manifest.write_text(json.dumps(bundle_manifest, indent=2) + "\n", encoding="utf-8")

if sys.platform == "darwin" and shutil.which("plutil"):
    subprocess.run(["plutil", "-lint", str(plist_path)], check=True, stdout=subprocess.DEVNULL)

# Ensure zero unexpected Contents/MacOS entries, zero Frameworks, zero symlinks, and 0755/0644 modes.
if list(macos_dir.iterdir()) != [dest_bin]:
    raise SystemExit(f"Contents/MacOS must contain only {exec_name}")
if (contents_dir / "Frameworks").exists():
    raise SystemExit("OwO Print.app must not bundle Contents/Frameworks")

for dirpath, dirnames, filenames in os.walk(app_dir, followlinks=False):
    dp = Path(dirpath)
    for item in [dp, *(dp / d for d in dirnames), *(dp / f for f in filenames)]:
        lst = item.lstat()
        if stat.S_ISLNK(lst.st_mode):
            raise SystemExit(f"symlink found in bundle: {item}")
        expected = 0o755 if (stat.S_ISDIR(lst.st_mode) or item == dest_bin) else 0o644
        os.chmod(item, expected)
        actual = stat.S_IMODE(item.lstat().st_mode)
        if actual != expected or (actual & 0o022) != 0:
            raise SystemExit(f"mode mismatch on {item}: {oct(actual)} != {oct(expected)}")

print(str(app_dir))
PY
)"

extract_dvv_team_id() {
  printf '%s\n' "$1" | sed -n 's/^TeamIdentifier=//p' | head -n 1 | tr -d '\r'
}

extract_dr_ou_unique() {
  # Fail-closed Designated Requirement subject.OU parser skipping quoted strings and /* ... */ comments.
  # Accepts both quoted ("8LQ6QL6WKH", digit-leading) and unquoted (ABCD123456, letter-leading)
  # Team IDs as emitted by macOS `codesign -d -r-`.
  python3 - "$1" <<'PY'
import sys

dr = sys.argv[1]
n = len(dr)
i = 0
found = None

while i < n:
    ch = dr[i]
    if ch == '"':
        i += 1
        closed = False
        while i < n:
            if dr[i] == "\\" and i + 1 < n:
                i += 2
                continue
            if dr[i] == '"':
                i += 1
                closed = True
                break
            i += 1
        if not closed:
            sys.exit(0)
        continue
    if ch == "/" and i + 1 < n and dr[i + 1] == "*":
        end = dr.find("*/", i + 2)
        if end == -1:
            sys.exit(0)
        i = end + 2
        continue
    if dr.startswith("subject.OU", i):
        prev_ok = i > 0 and dr[i - 1] == "["
        after = i + len("subject.OU")
        if not prev_ok or after >= n or dr[after] != "]":
            sys.exit(0)
        j = after + 1
        while j < n and dr[j].isspace():
            j += 1
        if j >= n or dr[j] != "=":
            sys.exit(0)
        j += 1
        while j < n and dr[j].isspace():
            j += 1
        if j >= n:
            sys.exit(0)
        if dr[j] == '"':
            j += 1
            start = j
            while j < n and dr[j] != '"':
                if dr[j] == "\\":
                    sys.exit(0)
                j += 1
            if j >= n:
                sys.exit(0)
            val = dr[start:j]
            j += 1
        else:
            start = j
            while j < n and dr[j].isalnum():
                j += 1
            val = dr[start:j]
            if j < n and not (
                dr[j].isspace()
                or dr[j] in ");"
                or (dr[j] == "/" and j + 1 < n and dr[j + 1] == "*")
            ):
                sys.exit(0)
        if not val or not val.isalnum():
            sys.exit(0)
        if found is not None and found != val:
            sys.exit(0)
        found = val
        i = j
        continue
    i += 1

if found:
    print(found)
PY
}

SIGNED="false"
if [ "$SIGN_MODE" = "sign" ] && [ "$(uname -s)" = "Darwin" ]; then
  command -v codesign >/dev/null 2>&1 || die "codesign not found on macOS" 1

  REQUESTED_IDENTITY="$EXPLICIT_IDENTITY"
  if [ -z "$REQUESTED_IDENTITY" ] && [ -n "${OWO_CODESIGN_IDENTITY:-}" ]; then
    REQUESTED_IDENTITY="$OWO_CODESIGN_IDENTITY"
  elif [ -z "$REQUESTED_IDENTITY" ] && [ -n "${OWO_DEV_CERT:-}" ]; then
    REQUESTED_IDENTITY="$OWO_DEV_CERT"
  fi

  # Resolve signing identity & X.509 subject.OU (never Apple Development CN parenthetical).
  RESOLVED_FIELDS="$(
    python3 - "$REQUESTED_IDENTITY" "$EXPLICIT_TEAM_ID" "$ALLOW_ADHOC" <<'PY'
import re
import shutil
import subprocess
import sys

raw_requested = sys.argv[1]
requested = raw_requested.strip()
team_override = sys.argv[2].strip()
allow_adhoc = sys.argv[3] == "1"
US = "\x1f"


def fail(msg: str) -> None:
    sys.stderr.write(f"package-app.sh: error: {msg}\n")
    sys.exit(1)


def emit(identity: str, cn: str, team_id: str, is_adhoc: bool, is_apple: bool) -> None:
    print(f"{identity}{US}{cn}{US}{team_id}{US}{1 if is_adhoc else 0}{US}{1 if is_apple else 0}")


def is_dev_id_cn(cn: str) -> bool:
    return cn == "Developer ID Application" or cn.startswith("Developer ID Application:")


def is_apple_signing_cn(cn: str) -> bool:
    return is_dev_id_cn(cn) or cn == "Apple Development" or cn.startswith("Apple Development:")


def extract_team_id_from_cn(cn: str) -> str:
    # Only Developer ID Application CN parentheticals carry Team ID; Apple Development CN
    # parentheticals carry a personal User ID and MUST come from X.509 subject.OU.
    if not is_dev_id_cn(cn):
        return ""
    m = re.search(r"\(([A-Z0-9]{10})\)\s*$", cn)
    return m.group(1) if m else ""


def extract_team_id_from_cert(sha1: str, cn: str) -> str:
    if not shutil.which("security") or not shutil.which("openssl"):
        return ""
    cert = subprocess.run(
        ["security", "find-certificate", "-a", "-Z", "-p", "-c", cn],
        capture_output=True,
        text=True,
    )
    if cert.returncode != 0 or not cert.stdout.strip():
        return ""
    pem_for_sha = ""
    current_sha = ""
    pem_lines: list[str] = []
    in_pem = False
    for line in cert.stdout.splitlines(keepends=True):
        m_sha = re.match(r"^SHA-1 hash:\s*([0-9A-Fa-f]{40})\b", line)
        if m_sha:
            current_sha = m_sha.group(1).upper()
            pem_lines = []
            in_pem = False
            continue
        if "-----BEGIN CERTIFICATE-----" in line:
            in_pem = True
            pem_lines = [line]
        elif in_pem:
            pem_lines.append(line)
            if "-----END CERTIFICATE-----" in line:
                in_pem = False
                if current_sha == sha1.upper():
                    pem_for_sha = "".join(pem_lines)
                    break
    if not pem_for_sha:
        return ""
    subj = subprocess.run(
        ["openssl", "x509", "-noout", "-subject"],
        input=pem_for_sha,
        capture_output=True,
        text=True,
    )
    if subj.returncode != 0:
        return ""
    subj_line = re.sub(r"^subject\s*=\s*", "", subj.stdout.strip())
    m = re.search(r"(?:^|[/,;\s])OU\s*=\s*([A-Z0-9]{10})(?:$|[/,;\s])", subj_line)
    return m.group(1) if m else ""


def list_keychain_identities() -> list[tuple[str, str]]:
    if not shutil.which("security"):
        return []
    proc = subprocess.run(
        ["security", "find-identity", "-v", "-p", "codesigning"],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        return []
    seen: set[tuple[str, str]] = set()
    out: list[tuple[str, str]] = []
    for line in proc.stdout.splitlines():
        m = re.match(r'^\s*\d+\)\s+([0-9A-Fa-f]{40})\s+"([^"]+)"', line)
        if m:
            pair = (m.group(1).upper(), m.group(2))
            if pair not in seen:
                seen.add(pair)
                out.append(pair)
    return out


def match_prefix(identities: list[tuple[str, str]], prefix: str) -> list[tuple[str, str]]:
    return [
        (sha1, cn)
        for sha1, cn in identities
        if cn == prefix or cn.startswith(prefix + ":") or cn.startswith(prefix + " ")
    ]


def filter_by_team(identities: list[tuple[str, str]], team: str) -> list[tuple[str, str]]:
    if not team:
        return identities
    exact: list[tuple[str, str]] = []
    missing_ou: list[tuple[str, str]] = []
    for sha1, cn in identities:
        cert_team = extract_team_id_from_cert(sha1, cn) or extract_team_id_from_cn(cn)
        if cert_team == team:
            exact.append((sha1, cn))
        elif not cert_team:
            missing_ou.append((sha1, cn))
    return exact if exact else missing_ou


def select_single(candidates: list[tuple[str, str]], label: str) -> tuple[str, str]:
    unique = dict(candidates)
    if len(unique) == 1:
        return next(iter(unique.items()))
    listed = "; ".join(f"{sha1} ({cn})" for sha1, cn in unique.items())
    fail(f"ambiguous signing identity for '{label}': {listed} (pass --team-id or --identity)")
    raise AssertionError("unreachable")


if raw_requested and not requested:
    fail("signing identity cannot be whitespace-only")

if requested == "-":
    if not allow_adhoc:
        fail("ad-hoc signing '-' disallowed without --allow-adhoc")
    emit("-", "-", "", True, False)
    sys.exit(0)

identities = list_keychain_identities()

if requested:
    req_upper = requested.upper()
    if re.fullmatch(r"[0-9A-F]{40}", req_upper):
        matches = [(sha1, cn) for sha1, cn in identities if sha1 == req_upper]
    else:
        exact = [(sha1, cn) for sha1, cn in identities if cn == requested]
        matches = exact if exact else match_prefix(identities, requested)
    matches = filter_by_team(matches, team_override)
    if not matches:
        fail(f"signing identity '{requested}' not found in Keychain")
    sha1, cn = select_single(matches, requested)
else:
    dev_id = filter_by_team(match_prefix(identities, "Developer ID Application"), team_override)
    if dev_id:
        sha1, cn = select_single(dev_id, "Developer ID Application")
    else:
        apple_dev = filter_by_team(match_prefix(identities, "Apple Development"), team_override)
        if apple_dev:
            sha1, cn = select_single(apple_dev, "Apple Development")
        elif allow_adhoc:
            emit("-", "-", "", True, False)
            sys.exit(0)
        else:
            fail(
                "no Developer ID Application or Apple Development signing identity found; "
                "pass --allow-adhoc for unsigned/ad-hoc smoke tests or --no-sign"
            )

is_apple = is_apple_signing_cn(cn)
team_id = team_override or extract_team_id_from_cert(sha1, cn) or extract_team_id_from_cn(cn)
if is_apple and not team_id:
    fail(f"unable to extract Apple Team ID (subject.OU) for '{cn}'; pass --team-id <TEAM_ID>")

emit(sha1, cn, team_id, False, is_apple)
PY
  )"

  IFS=$'\x1f' read -r RESOLVED_IDENTITY RESOLVED_CN RESOLVED_TEAM_ID IS_ADHOC IS_APPLE <<< "$RESOLVED_FIELDS"

  # Locate sibling codesign-owo.sh relatively (ADR-0002 compliant; zero personal paths).
  # Only auto-delegate when the sibling script enforces `-v` DR verification (post-owo-core#444);
  # explicit --codesign-script / OWO_CODESIGN_SCRIPT is always honored.
  HELPER_SCRIPT="$CODESIGN_SCRIPT"
  if [ -z "$HELPER_SCRIPT" ]; then
    SIBLING_HELPER="$ROOT_DIR/../owo-core-v2/scripts/codesign-owo.sh"
    if [ -f "$SIBLING_HELPER" ] \
      && grep -Fq "codesign --verify --deep --strict -v" "$SIBLING_HELPER"; then
      HELPER_SCRIPT="$SIBLING_HELPER"
    fi
  fi

  if [ -n "$HELPER_SCRIPT" ] && [ -f "$HELPER_SCRIPT" ]; then
    HELPER_CMD=(bash "$HELPER_SCRIPT" --identifier "$CANONICAL_BUNDLE_ID" --identity "$RESOLVED_IDENTITY")
    if [ -n "$RESOLVED_TEAM_ID" ]; then
      HELPER_CMD+=(--team-id "$RESOLVED_TEAM_ID")
    fi
    if [ "$IS_ADHOC" -eq 1 ]; then
      HELPER_CMD+=(--allow-adhoc)
    fi
    if [ "$USE_TIMESTAMP" -eq 1 ]; then
      HELPER_CMD+=(--timestamp)
    fi
    if [ "$DRY_RUN_SIGN" -eq 1 ]; then
      HELPER_CMD+=(--dry-run)
    fi
    HELPER_CMD+=(-- "$APP_DIR")
    "${HELPER_CMD[@]}"
  else
    if [ "$IS_ADHOC" -eq 0 ] && [ "$IS_APPLE" -eq 1 ] && [ -n "$RESOLVED_TEAM_ID" ]; then
      DR_EXPR="identifier \"${CANONICAL_BUNDLE_ID}\" and anchor apple generic and certificate leaf[subject.OU] = \"${RESOLVED_TEAM_ID}\" and ((certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.13] /* exists */) or (certificate 1[field.1.2.840.113635.100.6.2.1] /* exists */ and certificate leaf[field.1.2.840.113635.100.6.1.2] /* exists */))"
    else
      DR_EXPR="identifier \"${CANONICAL_BUNDLE_ID}\""
    fi
    TIMESTAMP_ARG="--timestamp=none"
    if [ "$USE_TIMESTAMP" -eq 1 ]; then
      TIMESTAMP_ARG="--timestamp"
    fi
    # CRITICAL (macOS 15.7 codesign(1)): --sign MUST precede --options runtime.
    CODESIGN_CMD=(
      codesign
      --force
      --sign "$RESOLVED_IDENTITY"
      --options runtime
      "$TIMESTAMP_ARG"
      --identifier "$CANONICAL_BUNDLE_ID"
      --requirements "=designated => ${DR_EXPR}"
      -- "$APP_DIR"
    )
    if [ "$DRY_RUN_SIGN" -eq 1 ]; then
      printf 'dry-run: identity=%s cn=%s team_id=%s identifier=%s\n' \
        "$RESOLVED_IDENTITY" "$RESOLVED_CN" "${RESOLVED_TEAM_ID:-none}" "$CANONICAL_BUNDLE_ID"
      printf 'dry-run: cmd='
      printf '%q ' "${CODESIGN_CMD[@]}"
      printf '\n'
    else
      "${CODESIGN_CMD[@]}"
    fi
  fi

  if [ "$DRY_RUN_SIGN" -eq 0 ]; then
    # Strict post-sign verification including `-v` (detects broken Designated Requirements).
    codesign --verify --deep --strict -v -- "$APP_DIR" \
      || die "codesign --verify --deep --strict -v failed for $APP_DIR" 1
    DVV_OUT="$(codesign -dvv -- "$APP_DIR" 2>&1)" \
      || die "codesign -dvv failed for $APP_DIR" 1
    # Capture stdout only so stderr's `Executable=<path>` cannot inject quotes or `/*` into DR parsing.
    DR_OUT="$(codesign -d -r- -- "$APP_DIR" 2>/dev/null)" \
      || die "codesign -d -r- failed for $APP_DIR" 1

    printf '%s\n' "$DVV_OUT" | grep -Fqx "Identifier=$CANONICAL_BUNDLE_ID" \
      || die "Identifier=$CANONICAL_BUNDLE_ID missing in codesign -dvv output" 1
    printf '%s\n' "$DVV_OUT" | grep -Eq '^CodeDirectory .*flags=0x[0-9a-fA-F]+\(([^)]*,)?runtime(,[^)]*)?\)' \
      || die "Hardened Runtime flag missing in codesign -dvv output" 1
    printf '%s\n' "$DR_OUT" | grep -Fq "identifier \"$CANONICAL_BUNDLE_ID\"" \
      || die "Designated Requirement missing identifier \"$CANONICAL_BUNDLE_ID\"" 1

    if [ "$IS_ADHOC" -eq 0 ] && [ "$IS_APPLE" -eq 1 ] && [ -n "$RESOLVED_TEAM_ID" ]; then
      DVV_TEAM="$(extract_dvv_team_id "$DVV_OUT")"
      DR_OU="$(extract_dr_ou_unique "$DR_OUT")"
      [ "$DVV_TEAM" = "$RESOLVED_TEAM_ID" ] \
        || die "TeamIdentifier mismatch: got '$DVV_TEAM', expected '$RESOLVED_TEAM_ID'" 1
      [ "$DR_OU" = "$RESOLVED_TEAM_ID" ] \
        || die "Designated Requirement subject.OU mismatch: got '${DR_OU:-none}', expected '$RESOLVED_TEAM_ID'" 1
      for req_tok in \
        "anchor apple generic" \
        "1.2.840.113635.100.6.2.6" \
        "1.2.840.113635.100.6.1.13" \
        "1.2.840.113635.100.6.2.1" \
        "1.2.840.113635.100.6.1.2"; do
        printf '%s\n' "$DR_OUT" | grep -Fq "$req_tok" \
          || die "Designated Requirement missing unified Dev/Prod token '$req_tok'" 1
      done
    fi
    SIGNED="true"
  fi
fi

echo "ok: packaged $APP_DIR (id=$CANONICAL_BUNDLE_ID, signed=$SIGNED, mode=$MODE)"
