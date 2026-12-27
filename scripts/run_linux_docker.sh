#!/usr/bin/env bash
# grandma-qa Tier 2 Local Engine: Clean Linux Docker container smoke test (v1.0.0)
# - Mounts single-source scripts/linux_inner_qa.sh (no duplicated heredoc)
# - Cross-host safe: POSIX `df -Pk`, dynamic `command -v unzip`, host UID/GID chown for Linux Docker
# - Non-root `ubuntu`, default `--network none`, `--pids-limit 256 --memory 1g`
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INNER_HARNESS="$SCRIPT_DIR/linux_inner_qa.sh"

PKG=""
PLATFORM="linux/amd64"
NETWORK="none"
ENTRY=""
TIMEOUT_SEC=35
OUTER_TIMEOUT_SEC=""
OUT_DIR=""
IMAGE="ubuntu:24.04"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --platform) PLATFORM="$2"; shift 2 ;;
    --network) NETWORK="$2"; shift 2 ;;
    --entry) ENTRY="$2"; shift 2 ;;
    --timeout) TIMEOUT_SEC="$2"; shift 2 ;;
    --outer-timeout) OUTER_TIMEOUT_SEC="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --image) IMAGE="$2"; shift 2 ;;
    *)
      if [[ -z "$PKG" ]]; then PKG="$1"; shift; else echo "Unknown arg: $1" >&2; exit 2; fi
      ;;
  esac
done

if [[ -z "$OUTER_TIMEOUT_SEC" ]]; then
  OUTER_TIMEOUT_SEC=$(( TIMEOUT_SEC * 3 + 90 ))
  if (( OUTER_TIMEOUT_SEC < 180 )); then
    OUTER_TIMEOUT_SEC=180
  fi
fi

if [[ -z "$PKG" || ! -e "$PKG" ]]; then
  echo "Usage: $0 <package_path> [--platform linux/amd64|linux/arm64] [--network none|bridge] [--entry relpath] [--timeout 35] [--out-dir dir]" >&2
  exit 2
fi

if [[ ! -f "$INNER_HARNESS" ]]; then
  echo "[ERROR] Missing inner harness script: $INNER_HARNESS" >&2
  exit 2
fi

PKG_ABS="$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).expanduser().resolve())' "$PKG")"
WORK_BASE="$(mktemp -d /tmp/grandma-qa-docker-work-XXXXXX)"
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$(mktemp -d /tmp/grandma-qa-docker-out-XXXXXX)"
else
  OUT_ABS="$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).expanduser().resolve())' "$OUT_DIR")"
  if ! python3 - "$PKG_ABS" "$OUT_ABS" <<'PY'
import os, sys
pkg, out = sys.argv[1], sys.argv[2]
try:
    common = os.path.commonpath([pkg, out])
except ValueError:
    sys.exit(0)
if common == pkg or common == out:
    sys.exit(1)
PY
  then
    echo "[BLOCKED] --out-dir ($OUT_ABS) must not overlap with input package ($PKG_ABS)." >&2
    exit 3
  fi
  if [[ -d "$OUT_DIR" && -n "$(ls -A "$OUT_DIR" 2>/dev/null)" ]]; then
    echo "[BLOCKED] --out-dir ($OUT_DIR) must be empty or non-existent so old logs/files are never mixed or altered." >&2
    exit 3
  fi
  mkdir -p "$OUT_DIR"
  OUT_DIR="$OUT_ABS"
fi
CONTAINER_NAME="grandma-qa-$(date +%s)-$$"

cleanup() {
  docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
  chmod -R u+w "$WORK_BASE" 2>/dev/null || true
  rm -rf "$WORK_BASE" || true
}
trap cleanup EXIT

write_status() {
  python3 - "$1" "$2" "$OUT_DIR" "${3:-}" <<'PY'
import json, pathlib, sys
status, reason, out_dir, p0_code = sys.argv[1:5]
issues = []
if p0_code:
    issues.append({"severity": "P0", "code": p0_code, "message": reason})
rep = {"status": status, "reason": reason, "out_dir": out_dir, "issues": issues}
(pathlib.Path(out_dir) / "linux_report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rep, ensure_ascii=False, indent=2))
PY
}

# 1. Check Docker daemon
if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
  write_status "DOCKER_NOT_RUNNING" "Docker daemon is not running or not installed; start Docker or use Tier 2 cloud Linux runner."
  exit 0
fi

# 2. POSIX disk guard (>= 5GB free on /) - `df -Pk` avoids LVM line wrapping on Linux!
FREE_KB="$(df -Pk / | awk 'NR==2 {print $4}')"
PKG_BYTES="$(python3 -c 'import os, pathlib, sys
p=pathlib.Path(sys.argv[1])
print(p.stat().st_size if p.is_file() else sum((pathlib.Path(dp)/fn).lstat().st_size for dp,_,fns in os.walk(p) for fn in fns if (pathlib.Path(dp)/fn).is_file() and not (pathlib.Path(dp)/fn).is_symlink()))' "$PKG_ABS")"
if [[ "$FREE_KB" =~ ^[0-9]+$ ]] && (( FREE_KB < 5242880 && PKG_BYTES > 52428800 )); then
  write_status "LOW_DISK_SPACE" "Less than 5GB free on root volume; refusing to unpack a >50MB package in local Docker."
  exit 0
fi

# 3. Stage package as read-only input (pre-unzip .zip/.tar.xz on host so bare ubuntu:24.04 needs neither unzip nor xz-utils)
STAGE_DIR="$WORK_BASE/stage_ro"
mkdir -p "$STAGE_DIR"
LOW_NAME="$(basename "$PKG_ABS" | tr '[:upper:]' '[:lower:]')"
STAGE_MODE="dir"

if [[ -d "$PKG_ABS" ]]; then
  cp -a "$PKG_ABS" "$STAGE_DIR/"
elif [[ "$LOW_NAME" == *.zip ]]; then
  UNZIP_BIN="$(command -v unzip || true)"
  if [[ -z "$UNZIP_BIN" ]]; then
    write_status "UNZIP_NOT_INSTALLED" "Host 'unzip' command not found; install unzip to test .zip archives in local Docker."
    exit 0
  fi
  if ! "$UNZIP_BIN" -q -o "$PKG_ABS" -d "$STAGE_DIR" </dev/null; then
    write_status "EXTRACT_FAILED" "ZIP extraction failed (corrupt or password-protected archive)." "LINUX_EXTRACT_FAILED"
    exit 0
  fi
elif [[ "$LOW_NAME" == *.tar.xz || "$LOW_NAME" == *.tar.bz2 ]]; then
  if ! tar -xf "$PKG_ABS" -C "$STAGE_DIR"; then
    write_status "EXTRACT_FAILED" "Archive extraction failed: $LOW_NAME" "LINUX_EXTRACT_FAILED"
    exit 0
  fi
elif [[ "$LOW_NAME" == *.tar.gz || "$LOW_NAME" == *.tgz || "$LOW_NAME" == *.tar ]]; then
  cp "$PKG_ABS" "$STAGE_DIR/pkg_archive.tar"
  STAGE_MODE="tar"
else
  write_status "UNSUPPORTED_FORMAT" "Linux container engine only supports .zip / .tar(.gz/.xz/.bz2) / directory, got: $LOW_NAME"
  exit 0
fi

# 4. Run container (resource-bounded + outer timeout guard; pass HOST_UID/HOST_GID so Linux hosts own output files cleanly)
DOCKER_RC=0
python3 - "$OUTER_TIMEOUT_SEC" "$CONTAINER_NAME" \
  docker run --rm \
    --name "$CONTAINER_NAME" \
    --platform "$PLATFORM" \
    --network "$NETWORK" \
    --pids-limit 256 \
    --memory 1g \
    -e "QA_STAGE_MODE=$STAGE_MODE" \
    -e "QA_ENTRY=$ENTRY" \
    -e "QA_TIMEOUT=$TIMEOUT_SEC" \
    -e "QA_BASELINE=ubuntu:24.04-minimal-nonroot" \
    -e "QA_PLATFORM=$PLATFORM" \
    -e "QA_NETWORK=$NETWORK" \
    -e "QA_ZERO_TOKEN=false" \
    -e "QA_HOST_UID=$(id -u)" \
    -e "QA_HOST_GID=$(id -g)" \
    -v "$STAGE_DIR:/qa_in:ro" \
    -v "$OUT_DIR:/qa_out:rw" \
    -v "$INNER_HARNESS:/qa_harness.sh:ro" \
    "$IMAGE" \
    /bin/bash /qa_harness.sh <<'PY' || DOCKER_RC=$?
import os, signal, subprocess, sys
outer_timeout = int(sys.argv[1])
container_name = sys.argv[2]
cmd = sys.argv[3:]
proc = subprocess.Popen(cmd, start_new_session=True)
try:
    sys.exit(proc.wait(timeout=outer_timeout))
except subprocess.TimeoutExpired:
    subprocess.run(["docker", "rm", "-f", container_name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        pass
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    sys.exit(124)
PY

# Host-side defense-in-depth: strip any symlinks in OUT_DIR before reading
find "$OUT_DIR" -type l -delete 2>/dev/null || true
if [[ "$DOCKER_RC" -eq 124 ]]; then
  write_status "CONTAINER_TIMEOUT" "Linux container exceeded outer timeout (${OUTER_TIMEOUT_SEC}s) and was forcibly removed." "LINUX_CONTAINER_TIMEOUT"
  exit 124
elif [[ -f "$OUT_DIR/linux_report.json" && ! -L "$OUT_DIR/linux_report.json" ]]; then
  cat "$OUT_DIR/linux_report.json"
else
  write_status "HARNESS_FAILED" "Linux container exited with code ${DOCKER_RC} without producing linux_report.json." "LINUX_HARNESS_FAILED"
  exit 1
fi
