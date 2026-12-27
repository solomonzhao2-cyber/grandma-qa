#!/usr/bin/env bash
# grandma-qa Stage B: macOS-only local controlled cleanroom smoke test (v1.0.0)
# - macOS-only guard (on Linux, use run_linux_docker.sh; on Windows, use Tier 2 cloud runner)
# - Dynamic HOST_PY resolution (works on Homebrew/pyenv Macs without Xcode CLT)
# - Optional screenshot hook via GRANDMA_QA_UI_HOOK env var (no private default paths)
# - Independent PGID via os.setsid() -> kills full process group cleanly
# - .app 8s cold-launch crash detection via Info.plist CFBundleExecutable
set -euo pipefail

PKG=""
ENTRY=""
TIMEOUT_SEC=30
OUT_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --entry) ENTRY="$2"; shift 2 ;;
    --timeout) TIMEOUT_SEC="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    *)
      if [[ -z "$PKG" ]]; then PKG="$1"; shift; else echo "Unknown arg: $1" >&2; exit 2; fi
      ;;
  esac
done

if [[ -z "$PKG" || ! -e "$PKG" ]]; then
  echo "Usage: $0 <package_path> [--entry relpath] [--timeout 30] [--out-dir dir]" >&2
  exit 2
fi

HOST_PY="$(command -v python3 || true)"
if [[ -z "$HOST_PY" ]]; then
  echo "[ERROR] python3 is required to run run_local_cleanroom.sh." >&2
  exit 2
fi

PKG_ABS="$("$HOST_PY" -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).expanduser().resolve())' "$PKG")"
WORK_BASE="$(mktemp -d /tmp/grandma-qa-local-work-XXXXXX)"
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$(mktemp -d /tmp/grandma-qa-local-out-XXXXXX)"
else
  OUT_ABS="$("$HOST_PY" -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).expanduser().resolve())' "$OUT_DIR")"
  if ! "$HOST_PY" - "$PKG_ABS" "$OUT_ABS" <<'PY'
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
    echo "[BLOCKED] --out-dir ($OUT_DIR) must be empty or non-existent so stale screenshots/logs are never mixed." >&2
    exit 3
  fi
  mkdir -p "$OUT_DIR"
  OUT_DIR="$OUT_ABS"
fi

if [[ "$(uname -s)" != "Darwin" ]]; then
  "$HOST_PY" - "$OUT_DIR" "$(uname -s)" <<'PY'
import json, pathlib, sys
rep = {
    "status": "SKIPPED_NON_MACOS",
    "reason": f"run_local_cleanroom.sh is macOS-only (detected {sys.argv[2]}). Use run_linux_docker.sh on Linux or run_cloud_qa.sh for cloud VMs.",
    "out_dir": sys.argv[1],
    "issues": [],
}
(pathlib.Path(sys.argv[1]) / "local_report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rep, ensure_ascii=False, indent=2))
PY
  rm -rf "$WORK_BASE" || true
  exit 0
fi

# Safely copy only regular files (never follow or preserve symlinks into evidence dir)
copy_regular_tree() {
  local src="$1" dst="$2"
  [[ ! -d "$src" || -L "$src" ]] && return 0
  mkdir -p "$dst"
  "$HOST_PY" - "$src" "$dst" <<'PY'
import os, pathlib, shutil, stat, sys
src, dst = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
for dp, dns, fns in os.walk(src, followlinks=False):
    dp_p = pathlib.Path(dp)
    dns[:] = [d for d in dns if not (dp_p / d).is_symlink()]
    rel_d = dp_p.relative_to(src)
    out_d = dst / rel_d
    out_d.mkdir(parents=True, exist_ok=True)
    for fn in fns:
        p = dp_p / fn
        try:
            st = p.lstat()
            if stat.S_ISREG(st.st_mode):
                shutil.copy2(p, out_d / fn)
        except OSError:
            pass
PY
}

PGIDS=()
DMG_MNT=""

collect_tree_pids() {
  local root_pgid="$1"
  [[ -z "$root_pgid" ]] && return 0
  "$HOST_PY" - "$root_pgid" <<'PY' 2>/dev/null || true
import subprocess, sys
root = int(sys.argv[1])
out = subprocess.check_output(["ps", "-axo", "pid=,ppid=,pgid="], text=True)
children = {}
pgid_members = set()
all_pids = set()
for line in out.splitlines():
    parts = line.split()
    if len(parts) < 3:
        continue
    try:
        pid, ppid, pgid = int(parts[0]), int(parts[1]), int(parts[2])
    except ValueError:
        continue
    all_pids.add(pid)
    children.setdefault(ppid, []).append(pid)
    if pgid == root or pid == root:
        pgid_members.add(pid)

seen = set()
stack = list(pgid_members)
if root in all_pids:
    stack.append(root)
while stack:
    cur = stack.pop()
    if cur in seen:
        continue
    seen.add(cur)
    for ch in children.get(cur, ()):
        if ch not in seen:
            stack.append(ch)
for p in sorted(seen):
    print(p)
PY
}

kill_pgid() {
  local pgid="$1"
  [[ -z "$pgid" ]] && return 0
  local tree_pids pid
  tree_pids="$(collect_tree_pids "$pgid")"
  kill -TERM -- "-$pgid" 2>/dev/null || kill -TERM "$pgid" 2>/dev/null || true
  for pid in $tree_pids; do
    kill -TERM "$pid" 2>/dev/null || true
  done
  sleep 1
  tree_pids="$(collect_tree_pids "$pgid")"
  kill -KILL -- "-$pgid" 2>/dev/null || kill -KILL "$pgid" 2>/dev/null || true
  for pid in $tree_pids; do
    kill -KILL "$pid" 2>/dev/null || true
  done
}

cleanup() {
  for pgid in "${PGIDS[@]:-}"; do
    kill_pgid "$pgid"
  done
  if [[ -n "$DMG_MNT" ]]; then
    hdiutil detach -force "$DMG_MNT" >/dev/null 2>&1 || true
  fi
  chmod -R u+w "$WORK_BASE" 2>/dev/null || true
  rm -rf "$WORK_BASE" || true
}
trap cleanup EXIT

TEST_DIR="$WORK_BASE/Grandma 测试 Desktop"
FAKE_HOME="$WORK_BASE/fake_home"
FAKE_TMP="$WORK_BASE/fake_tmp"
mkdir -p "$TEST_DIR" "$FAKE_HOME" "$FAKE_TMP"

LOW_NAME="$(basename "$PKG_ABS" | tr '[:upper:]' '[:lower:]')"
if [[ -d "$PKG_ABS" ]]; then
  cp -a "$PKG_ABS" "$TEST_DIR/"
elif [[ "$LOW_NAME" == *.zip ]]; then
  UNZIP_BIN="$(command -v unzip || echo /usr/bin/unzip)"
  if ! "$UNZIP_BIN" -q -o "$PKG_ABS" -d "$TEST_DIR" </dev/null; then
    "$HOST_PY" - "$OUT_DIR" <<'PY'
import json, pathlib, sys
rep = {
    "status": "EXTRACT_FAILED",
    "reason": "Local ZIP extraction failed (archive may be corrupt or encrypted)",
    "out_dir": sys.argv[1],
    "issues": [{"severity": "P0", "code": "LOCAL_EXTRACT_FAILED", "message": "Local macOS ZIP extraction failed (archive may be corrupt or password-protected)"}],
}
(pathlib.Path(sys.argv[1]) / "local_report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rep, ensure_ascii=False, indent=2))
PY
    exit 0
  fi
elif [[ "$LOW_NAME" == *.tar.gz || "$LOW_NAME" == *.tgz || "$LOW_NAME" == *.tar || "$LOW_NAME" == *.tar.xz || "$LOW_NAME" == *.tar.bz2 ]]; then
  if ! tar -xf "$PKG_ABS" -C "$TEST_DIR"; then
    "$HOST_PY" - "$OUT_DIR" <<'PY'
import json, pathlib, sys
rep = {
    "status": "EXTRACT_FAILED",
    "reason": "Local TAR extraction failed",
    "out_dir": sys.argv[1],
    "issues": [{"severity": "P0", "code": "LOCAL_EXTRACT_FAILED", "message": "Local macOS TAR extraction failed"}],
}
(pathlib.Path(sys.argv[1]) / "local_report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rep, ensure_ascii=False, indent=2))
PY
    exit 0
  fi
elif [[ "$LOW_NAME" == *.dmg ]]; then
  DMG_MNT="$WORK_BASE/dmg_mnt"
  mkdir -p "$DMG_MNT"
  if ! printf 'Y\n' | hdiutil attach -nobrowse -readonly -noverify -mountpoint "$DMG_MNT" "$PKG_ABS" >/dev/null 2>&1; then
    "$HOST_PY" - "$OUT_DIR" <<'PY'
import json, pathlib, sys
rep = {
    "status": "DMG_MOUNT_FAILED",
    "out_dir": sys.argv[1],
    "issues": [{"severity": "P0", "code": "LOCAL_DMG_MOUNT_FAILED", "message": "Failed to mount .dmg image read-only on macOS"}],
}
(pathlib.Path(sys.argv[1]) / "local_report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rep, ensure_ascii=False, indent=2))
PY
    exit 0
  fi
  cp -a "$DMG_MNT/." "$TEST_DIR/" 2>/dev/null || true
  hdiutil detach -force "$DMG_MNT" >/dev/null 2>&1 || true
  DMG_MNT=""
elif [[ "$LOW_NAME" == *.pkg || "$LOW_NAME" == *.mpkg ]]; then
  cp -a "$PKG_ABS" "$TEST_DIR/"
elif [[ "$LOW_NAME" == *.html || "$LOW_NAME" == *.htm ]]; then
  cp "$PKG_ABS" "$TEST_DIR/"
else
  "$HOST_PY" - "$LOW_NAME" "$OUT_DIR" <<'PY'
import json, pathlib, sys
rep = {"status": "SKIPPED", "reason": "Unsupported local macOS cleanroom format: " + sys.argv[1], "out_dir": sys.argv[2], "issues": []}
(pathlib.Path(sys.argv[2]) / "local_report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rep, ensure_ascii=False, indent=2))
PY
  exit 0
fi

# Resolve single top-level directory (ignoring __MACOSX, hidden junk, and .app/.pkg/.mpkg bundles)
TOP_ITEMS=()
while IFS= read -r item; do
  [[ -n "$item" ]] && TOP_ITEMS+=("$item")
done < <(find "$TEST_DIR" -mindepth 1 -maxdepth 1 ! -name '.*' ! -name '__MACOSX' | sort)

APP_ROOT="$TEST_DIR"
if [[ "${#TOP_ITEMS[@]}" -eq 1 && -d "${TOP_ITEMS[0]}" ]]; then
  TOP0_LOW="$(echo "${TOP_ITEMS[0]}" | tr '[:upper:]' '[:lower:]')"
  if [[ "$TOP0_LOW" != *.app && "$TOP0_LOW" != *.pkg && "$TOP0_LOW" != *.mpkg ]]; then
    APP_ROOT="${TOP_ITEMS[0]}"
  fi
fi

# 1. Check Mach-O otool -L for /opt/homebrew or /usr/local leaks (keep .venv/ scanned)
OTOOL_LEAKS="$OUT_DIR/otool_leaks.txt"
: > "$OTOOL_LEAKS"
if command -v otool >/dev/null 2>&1; then
  while IFS= read -r f; do
    if file "$f" 2>/dev/null | grep -q "Mach-O"; then
      leaks="$(otool -L "$f" 2>/dev/null | grep -E '(/opt/homebrew|/usr/local/Cellar|/usr/local/opt)' || true)"
      if [[ -n "$leaks" ]]; then
        echo "=== $f ===" >> "$OTOOL_LEAKS"
        echo "$leaks" >> "$OTOOL_LEAKS"
      fi
    fi
  done < <(find "$APP_ROOT" -type f ! -path '*/.git/*' ! -path '*/__MACOSX/*' ! -name '.DS_Store' ! -name '._*' \( -perm +111 -o -name '*.dylib' -o -name '*.so' \) 2>/dev/null)
fi

# 2. Platform-filtered entry selection (runnable apps/scripts beat static .html; never follow symlinks)
TARGET_ENTRY=""
ONLY_SH_WARNING="false"
if [[ -n "$ENTRY" ]]; then
  if [[ -e "$APP_ROOT/$ENTRY" ]]; then
    TARGET_ENTRY="$APP_ROOT/$ENTRY"
  elif [[ -e "$TEST_DIR/$ENTRY" ]]; then
    TARGET_ENTRY="$TEST_DIR/$ENTRY"
  fi
else
  TARGET_ENTRY="$("$HOST_PY" - "$APP_ROOT" <<'PY'
import os, pathlib, sys
root = pathlib.Path(sys.argv[1])
bad_words = ("uninstall", "remove", "fix", "firewall", "repair", "reset")
cands = []
for p in sorted(root.iterdir(), key=lambda x: x.name):
    name = p.name
    low = name.lower()
    if name.startswith(".") or name == "__MACOSX" or p.is_symlink():
        continue
    if any(b in low for b in bad_words):
        continue
    if p.is_dir():
        if low.endswith((".app", ".pkg", ".mpkg")):
            cands.append((1, 0, len(name), low, str(p)))
        continue
    if not p.is_file():
        continue
    if low.endswith((".bat", ".cmd", ".exe", ".dll", ".txt", ".md", ".json", ".yaml", ".yml", ".ini", ".cfg", ".log")):
        continue
    prio = 9
    if low.endswith(".command"):
        prio = 0
    elif low.endswith((".pkg", ".mpkg")):
        prio = 1
    elif low.endswith(".sh"):
        prio = 3
    elif low.endswith((".html", ".htm")):
        prio = 4
    elif os.access(p, os.X_OK):
        prio = 2
    else:
        continue
    name_boost = 0 if (low.startswith(("01_", "00_start", "start", "run", "launch")) or any(k in name for k in ("启动", "点我", "运行")) or low == "index.html") else 1
    cands.append((prio, name_boost, len(name), low, str(p)))
cands.sort()
print(cands[0][4] if cands else "")
PY
)"
fi

TARGET_ENTRY_LOW="$(echo "$TARGET_ENTRY" | tr '[:upper:]' '[:lower:]')"
if [[ -n "$TARGET_ENTRY_LOW" && "$TARGET_ENTRY_LOW" == *.sh ]]; then
  ONLY_SH_WARNING="true"
fi

# 3. Gatekeeper simulation on macOS (-s prevents symlink dereference; --type install for .pkg/.mpkg)
GATEKEEPER_STATUS="NOT_APPLICABLE"
GATEKEEPER_DETAIL=""
if [[ -n "$TARGET_ENTRY" && ! -L "$TARGET_ENTRY" ]]; then
  if [[ "$TARGET_ENTRY_LOW" != *.html && "$TARGET_ENTRY_LOW" != *.htm ]] && [[ "$TARGET_ENTRY_LOW" == *.app || "$TARGET_ENTRY_LOW" == *.pkg || "$TARGET_ENTRY_LOW" == *.mpkg || "$TARGET_ENTRY_LOW" == *.command || -x "$TARGET_ENTRY" ]]; then
    SPCTL_TYPE="execute"
    if [[ "$TARGET_ENTRY_LOW" == *.pkg || "$TARGET_ENTRY_LOW" == *.mpkg ]]; then
      SPCTL_TYPE="install"
    fi
    xattr -ws com.apple.quarantine "0081;00000000;Safari;" "$TARGET_ENTRY" 2>/dev/null || true
    if spctl_out="$(spctl --assess --type "$SPCTL_TYPE" --verbose "$TARGET_ENTRY" 2>&1)"; then
      GATEKEEPER_STATUS="ACCEPTED"
      GATEKEEPER_DETAIL="$spctl_out"
    else
      GATEKEEPER_STATUS="BLOCKED_UNSIGNED_OR_UNNOTARIZED"
      GATEKEEPER_DETAIL="$spctl_out"
    fi
    if [[ "$SPCTL_TYPE" == "install" ]] && command -v pkgutil >/dev/null 2>&1; then
      pkg_sig="$(pkgutil --check-signature "$TARGET_ENTRY" 2>&1 | head -n 5 || true)"
      GATEKEEPER_DETAIL="${GATEKEEPER_DETAIL}"$'\n'"${pkg_sig}"
    fi
    xattr -drs com.apple.quarantine "$APP_ROOT" 2>/dev/null || true
  fi
fi

# Optional external screenshot hook via GRANDMA_QA_UI_HOOK env var
# Contract: <hook> <url_or_html_path> --out-dir <dir> (exit 0 = OK, exit 1 = OK with UI errors)
run_ui_screenshot() {
  local target_url_or_file="$1"
  local shot_dir="$OUT_DIR/screenshots"
  local ui_hook="${GRANDMA_QA_UI_HOOK:-}"
  if [[ -z "$ui_hook" || ! -f "$ui_hook" ]]; then
    echo "UI_HOOK_NOT_CONFIGURED"
    return 0
  fi
  mkdir -p "$shot_dir"
  local rc=0
  "$HOST_PY" - "$ui_hook" "$target_url_or_file" "$shot_dir" <<'PY' || rc=$?
import os, subprocess, sys, pathlib
hook, target, out_d = sys.argv[1], sys.argv[2], pathlib.Path(sys.argv[3])
cmd = [hook, target, "--out-dir", str(out_d)] if os.access(hook, os.X_OK) else [sys.executable, hook, target, "--out-dir", str(out_d)]
try:
    p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=45, text=True)
    (out_d / "ui_check_stdout.txt").write_text(p.stdout, encoding="utf-8")
    (out_d / "ui_check_stderr.txt").write_text(p.stderr, encoding="utf-8")
    sys.exit(p.returncode)
except subprocess.TimeoutExpired:
    sys.exit(124)
PY
  if [[ "$rc" -eq 0 ]]; then
    echo "OK"
  elif [[ "$rc" -eq 1 ]]; then
    echo "OK_WITH_UI_ERRORS"
  elif [[ "$rc" -eq 124 ]]; then
    echo "TIMEOUT_45S"
  else
    echo "FAILED_RC_${rc}"
  fi
}

# Static HTML fast path
if [[ "$TARGET_ENTRY_LOW" == *.html || "$TARGET_ENTRY_LOW" == *.htm ]]; then
  PREVIEW_DIR="$OUT_DIR/static_preview"
  rm -rf "$PREVIEW_DIR" && mkdir -p "$PREVIEW_DIR"
  copy_regular_tree "$TEST_DIR" "$PREVIEW_DIR/$(basename "$TEST_DIR")"
  REL_FROM_TEST="${TARGET_ENTRY#"$TEST_DIR"/}"
  PERSIST_HTML="$PREVIEW_DIR/$(basename "$TEST_DIR")/$REL_FROM_TEST"
  SHOT_STATUS="$(run_ui_screenshot "$PERSIST_HTML")"
  "$HOST_PY" - "$PERSIST_HTML" "$OUT_DIR" "$GATEKEEPER_STATUS" "$SHOT_STATUS" <<'PY'
import json, pathlib, sys
entry, out_dir, gk, shot = sys.argv[1:5]
issues = []
if shot == "OK_WITH_UI_ERRORS":
    issues.append({"severity": "P1", "code": "LOCAL_UI_ERRORS", "message": "Static HTML page emitted console/page errors during rendering (see screenshots/ui_check_stdout.txt)"})
rep = {
    "status": "STATIC_HTML_READY",
    "entry": entry,
    "unicode_space_path_tested": True,
    "gatekeeper_status": gk,
    "screenshot_status": shot,
    "screenshot_dir": str(pathlib.Path(out_dir) / "screenshots") if shot not in ("UI_HOOK_NOT_CONFIGURED", "NOT_APPLICABLE") else "",
    "out_dir": out_dir,
    "issues": issues,
    "note": "Static HTML persisted under out_dir/static_preview.",
}
(pathlib.Path(out_dir) / "local_report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rep, ensure_ascii=False, indent=2))
PY
  exit 0
fi

if [[ -z "$TARGET_ENTRY" || "$TARGET_ENTRY_LOW" == *.pkg || "$TARGET_ENTRY_LOW" == *.mpkg ]]; then
  "$HOST_PY" - "$TARGET_ENTRY" "$OUT_DIR" "$GATEKEEPER_STATUS" "$GATEKEEPER_DETAIL" "$OTOOL_LEAKS" <<'PY'
import json, pathlib, sys
entry, out_dir, gk, gkd, otool_f = sys.argv[1:6]
leaks = pathlib.Path(otool_f).read_text(encoding="utf-8", errors="replace").strip()
issues = []
if leaks:
    issues.append({"severity": "P0", "code": "LOCAL_OTOOL_HOMEBREW_LEAK", "message": "Mach-O binary/library links developer /opt/homebrew or /usr/local dylibs (see otool_leaks.txt)"})
rep = {
    "status": "NO_CLI_ENTRY" if not entry else "INSTALLER_CHECKED",
    "entry": entry,
    "launch_tested": False,
    "gatekeeper_status": gk,
    "gatekeeper_detail": gkd,
    "otool_homebrew_leaks": bool(leaks),
    "out_dir": out_dir,
    "issues": issues,
    "note": "macOS .pkg/.mpkg installer checked via spctl --type install & pkgutil; interactive install wizard not executed." if entry else "No runnable macOS entry found.",
}
(pathlib.Path(out_dir) / "local_report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rep, ensure_ascii=False, indent=2))
PY
  exit 0
fi

# For .app bundles: resolve Info.plist CFBundleExecutable and run an 8s cold-launch crash smoke test
IS_APP_BUNDLE="false"
LAUNCH_TARGET="$TARGET_ENTRY"
if [[ "$TARGET_ENTRY_LOW" == *.app ]]; then
  IS_APP_BUNDLE="true"
  LAUNCH_TARGET="$("$HOST_PY" - "$TARGET_ENTRY" <<'PY'
import pathlib, plistlib, sys
app = pathlib.Path(sys.argv[1])
plist_p = app / "Contents" / "Info.plist"
exe = ""
if plist_p.is_file():
    try:
        with plist_p.open("rb") as f:
            data = plistlib.load(f)
        exe = str(data.get("CFBundleExecutable") or "")
    except Exception:
        exe = ""
if exe:
    cand = app / "Contents" / "MacOS" / exe
    if cand.is_file():
        print(str(cand))
        sys.exit(0)
macos_dir = app / "Contents" / "MacOS"
if macos_dir.is_dir():
    for c in sorted(macos_dir.iterdir()):
        if c.is_file() and not c.name.startswith("."):
            print(str(c))
            sys.exit(0)
print("")
PY
)"
  if [[ -z "$LAUNCH_TARGET" ]]; then
    "$HOST_PY" - "$TARGET_ENTRY" "$OUT_DIR" "$GATEKEEPER_STATUS" "$GATEKEEPER_DETAIL" "$OTOOL_LEAKS" <<'PY'
import json, pathlib, sys
entry, out_dir, gk, gkd, otool_f = sys.argv[1:6]
leaks = pathlib.Path(otool_f).read_text(encoding="utf-8", errors="replace").strip()
issues = [{"severity": "P0", "code": "LOCAL_APP_MISSING_EXECUTABLE", "message": ".app bundle has no valid Contents/MacOS executable (Info.plist CFBundleExecutable missing or invalid)"}]
if leaks:
    issues.append({"severity": "P0", "code": "LOCAL_OTOOL_HOMEBREW_LEAK", "message": "Mach-O binary/library links developer /opt/homebrew or /usr/local dylibs"})
rep = {
    "status": "APP_BUNDLE_INVALID",
    "entry": entry,
    "launch_tested": False,
    "gatekeeper_status": gk,
    "gatekeeper_detail": gkd,
    "otool_homebrew_leaks": bool(leaks),
    "out_dir": out_dir,
    "issues": issues,
}
(pathlib.Path(out_dir) / "local_report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rep, ensure_ascii=False, indent=2))
PY
    exit 0
  fi
fi

# Check +x permission bit explicitly on LAUNCH_TARGET
ENTRY_HAD_EXEC_BIT="no"
if [[ -x "$LAUNCH_TARGET" ]]; then
  ENTRY_HAD_EXEC_BIT="yes"
else
  "$HOST_PY" - "$TARGET_ENTRY" "$OUT_DIR" "$GATEKEEPER_STATUS" "$GATEKEEPER_DETAIL" "$OTOOL_LEAKS" "$ONLY_SH_WARNING" <<'PY'
import json, pathlib, sys
entry, out_dir, gk, gkd, otool_f, only_sh = sys.argv[1:7]
leaks = pathlib.Path(otool_f).read_text(encoding="utf-8", errors="replace").strip()
issues = [{"severity": "P0", "code": "LOCAL_EXEC_BIT_MISSING", "message": "Entry point lacks executable permission bit (+x); Finder double-click will fail"}]
if leaks:
    issues.append({"severity": "P0", "code": "LOCAL_OTOOL_HOMEBREW_LEAK", "message": "Mach-O binary/library links developer /opt/homebrew or /usr/local dylibs"})
rep = {
    "status": "EXEC_PERMISSION_MISSING",
    "entry": entry,
    "launch_tested": False,
    "entry_had_exec_bit": "no",
    "only_sh_not_doubleclickable": only_sh == "true",
    "gatekeeper_status": gk,
    "gatekeeper_detail": gkd,
    "otool_homebrew_leaks": bool(leaks),
    "out_dir": out_dir,
    "issues": issues,
    "note": "Entry lacks +x; refused silent bash bypass to avoid false pass.",
}
(pathlib.Path(out_dir) / "local_report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rep, ensure_ascii=False, indent=2))
PY
  exit 0
fi

list_ports() {
  local pgid="${1:-}"
  if [[ -n "$pgid" ]]; then
    {
      lsof -nP -a -g "$pgid" -iTCP -sTCP:LISTEN 2>/dev/null || true
      local tree_csv
      tree_csv="$(collect_tree_pids "$pgid" | paste -sd, -)"
      if [[ -n "$tree_csv" ]]; then
        lsof -nP -a -p "$tree_csv" -iTCP -sTCP:LISTEN 2>/dev/null || true
      fi
    } | awk '$NF=="(LISTEN)" {split($(NF-1),a,":"); p=a[length(a)]; if (p ~ /^[0-9]+$/) print p}' | LC_ALL=C sort -u || true
  else
    lsof -nP -iTCP -sTCP:LISTEN 2>/dev/null | awk 'NR>1 && $NF=="(LISTEN)" {split($(NF-1),a,":"); p=a[length(a)]; if (p ~ /^[0-9]+$/) print p}' | LC_ALL=C sort -u || true
  fi
}

pgid_alive() {
  local pgid="$1"
  if ps -axo pid=,pgid=,stat= 2>/dev/null | awk -v g="$pgid" '($1 == g || $2 == g) && $3 !~ /^Z/ { found=1; exit } END { exit !found }'; then
    return 0
  fi
  local tree_csv
  tree_csv="$(collect_tree_pids "$pgid" | paste -sd, -)"
  [[ -z "$tree_csv" ]] && return 1
  ps -o pid=,stat= -p "$tree_csv" 2>/dev/null | awk '$2 !~ /^Z/ { found=1; exit } END { exit !found }'
}

PORTS_BEFORE="$WORK_BASE/ports_before.txt"
list_ports > "$PORTS_BEFORE"

# Feed 50 newlines to stdin so `.command` scripts ending with `read -p "Press Enter"` exit 0 instead of EOF exit 1
STDIN_ENTER="$WORK_BASE/stdin_enter.txt"
"$HOST_PY" -c 'import pathlib, sys; pathlib.Path(sys.argv[1]).write_text("\n" * 50, encoding="ascii")' "$STDIN_ENTER"

LAST_PGID=""
run_isolated_pgid() {
  local target="$1" out_f="$2" err_f="$3"
  local start_cwd="$APP_ROOT"
  local target_low
  target_low="$(echo "$target" | tr '[:upper:]' '[:lower:]')"
  if [[ "$target_low" == *.command ]]; then
    start_cwd="$FAKE_HOME"
  fi
  env -i \
    HOME="$FAKE_HOME" \
    TMPDIR="$FAKE_TMP" \
    LANG="en_US.UTF-8" \
    LC_ALL="en_US.UTF-8" \
    PATH="/usr/bin:/bin:/usr/sbin:/sbin" \
    "$HOST_PY" -c '
import errno, os, sys
cwd, target = sys.argv[1], sys.argv[2]
os.chdir(cwd)
os.setsid()
try:
    os.execv(target, [target])
except OSError as e:
    if e.errno == errno.ENOEXEC:
        os.execv("/bin/sh", ["sh", target])
    raise
' "$start_cwd" "$target" <"$STDIN_ENTER" >"$out_f" 2>"$err_f" &
  LAST_PGID=$!
}

STDOUT1="$OUT_DIR/run1_stdout.log"
STDERR1="$OUT_DIR/run1_stderr.log"
run_isolated_pgid "$LAUNCH_TARGET" "$STDOUT1" "$STDERR1"
PGID1="$LAST_PGID"
PGIDS+=("$PGID1")

EXIT1="RUNNING"
NEW_PORT=""
HTTP_STATUS=""
SHOT_STATUS="NOT_APPLICABLE"
RUN_WAIT="$TIMEOUT_SEC"
if [[ "$IS_APP_BUNDLE" == "true" ]]; then
  RUN_WAIT=8
fi
ELAPSED=0
while (( ELAPSED < RUN_WAIT )); do
  DIFF_PORT="$(list_ports "$PGID1" | head -n 1 || true)"
  if [[ -z "$DIFF_PORT" ]]; then
    PORTS_NOW="$WORK_BASE/ports_now.txt"
    list_ports > "$PORTS_NOW"
    DIFF_PORT="$(LC_ALL=C comm -13 "$PORTS_BEFORE" "$PORTS_NOW" | head -n 1 || true)"
  fi
  if [[ -n "$DIFF_PORT" ]]; then
    NEW_PORT="$DIFF_PORT"
    PROBE_URL="http://127.0.0.1:${NEW_PORT}/"
    HTTP_STATUS="$(curl -sS -m 3 -o /dev/null -w '%{http_code}' "$PROBE_URL" 2>/dev/null || echo "CURL_ERR")"
    if [[ "$HTTP_STATUS" == "CURL_ERR" ]]; then
      V6_URL="http://[::1]:${NEW_PORT}/"
      V6_ST="$(curl -g -sS -m 3 -o /dev/null -w '%{http_code}' "$V6_URL" 2>/dev/null || echo "CURL_ERR")"
      if [[ "$V6_ST" != "CURL_ERR" ]]; then
        PROBE_URL="$V6_URL"
        HTTP_STATUS="$V6_ST"
      fi
    fi
    SHOT_STATUS="$(run_ui_screenshot "$PROBE_URL")"
    break
  fi
  if ! pgid_alive "$PGID1"; then
    if wait "$PGID1" 2>/dev/null; then EXIT1="0"; else EXIT1="$?"; fi
    break
  fi
  sleep 1
  ELAPSED=$((ELAPSED + 1))
done

DUP_EXIT="SKIPPED"
RESTART_EXIT="SKIPPED"
PORT_RELEASED="true"
if [[ "$IS_APP_BUNDLE" == "true" ]]; then
  DUP_EXIT="SKIPPED_GUI_APP"
  RESTART_EXIT="SKIPPED_GUI_APP"
  kill_pgid "$PGID1"
elif [[ "$EXIT1" == "RUNNING" || -n "$NEW_PORT" ]]; then
  run_isolated_pgid "$LAUNCH_TARGET" "$OUT_DIR/dup_stdout.log" "$OUT_DIR/dup_stderr.log"
  PGID2="$LAST_PGID"
  PGIDS+=("$PGID2")
  sleep 4
  if ! pgid_alive "$PGID2"; then
    if wait "$PGID2" 2>/dev/null; then DUP_EXIT="0"; else DUP_EXIT="$?"; fi
  else
    DUP_EXIT="RUNNING_CONCURRENT"
    kill_pgid "$PGID2"
  fi

  kill_pgid "$PGID1"
  if [[ -n "$NEW_PORT" ]]; then
    PORT_RELEASED="false"
    for _ in 1 2 3 4 5 6 7 8; do
      if ! list_ports | grep -qx "$NEW_PORT"; then
        PORT_RELEASED="true"
        break
      fi
      sleep 1
    done
  fi

  if [[ "$PORT_RELEASED" == "true" ]]; then
    run_isolated_pgid "$LAUNCH_TARGET" "$OUT_DIR/restart_stdout.log" "$OUT_DIR/restart_stderr.log"
    PGID3="$LAST_PGID"
    PGIDS+=("$PGID3")
    sleep 4
    if pgid_alive "$PGID3"; then
      RESTART_EXIT="RUNNING_OK"
      kill_pgid "$PGID3"
    else
      if wait "$PGID3" 2>/dev/null; then RESTART_EXIT="0"; else RESTART_EXIT="$?"; fi
    fi
  else
    RESTART_EXIT="SKIPPED_PORT_NOT_RELEASED"
  fi
fi

if [[ -d "$APP_ROOT/logs" && ! -L "$APP_ROOT/logs" ]]; then
  copy_regular_tree "$APP_ROOT/logs" "$OUT_DIR/app_logs"
fi

"$HOST_PY" - "$TARGET_ENTRY" "$OUT_DIR" "$GATEKEEPER_STATUS" "$GATEKEEPER_DETAIL" "$OTOOL_LEAKS" "$ENTRY_HAD_EXEC_BIT" "$ONLY_SH_WARNING" "$EXIT1" "$NEW_PORT" "$HTTP_STATUS" "$SHOT_STATUS" "$DUP_EXIT" "$PORT_RELEASED" "$RESTART_EXIT" <<'PY'
import json, pathlib, sys
entry, out_dir, gk, gkd, otool_f, exec_bit, only_sh, exit1, port, http_st, shot_st, dup_ex, port_rel, rst_ex = sys.argv[1:15]
leaks = pathlib.Path(otool_f).read_text(encoding="utf-8", errors="replace").strip()
issues = []
if leaks:
    issues.append({"severity": "P0", "code": "LOCAL_OTOOL_HOMEBREW_LEAK", "message": "Mach-O binary/library links developer /opt/homebrew or /usr/local dylibs (see otool_leaks.txt)"})
if exit1 not in ("RUNNING", "0") and not port:
    issues.append({"severity": "P0", "code": "LOCAL_RUN_CRASHED", "message": f"Local macOS cleanroom first launch crashed (exit={exit1}) with no listening port (see run1_stderr.log)"})
if port and (http_st == "CURL_ERR" or (http_st.isdigit() and int(http_st) >= 500)):
    issues.append({"severity": "P0", "code": "LOCAL_HTTP_FAILED", "message": f"Service listened on port {port} but HTTP probe failed (HTTP={http_st})"})
if port_rel != "true":
    issues.append({"severity": "P0", "code": "LOCAL_PORT_NOT_RELEASED", "message": f"Port {port} was not released after shutdown; restarting will collide"})
if rst_ex not in ("RUNNING_OK", "SKIPPED", "SKIPPED_GUI_APP"):
    issues.append({"severity": "P0", "code": "LOCAL_RESTART_FAILED", "message": f"Restart idempotency test failed (restart_exit={rst_ex})"})
if only_sh == "true":
    issues.append({"severity": "P1", "code": "LOCAL_ONLY_SH_ENTRY", "message": "macOS entry is only a .sh script; Finder double-click opens a text editor instead of running (use .command or .app)"})
if shot_st == "OK_WITH_UI_ERRORS":
    issues.append({"severity": "P1", "code": "LOCAL_UI_ERRORS", "message": "Browser console/page errors detected during first-screen render (see screenshots/ui_check_stdout.txt)"})
rep = {
    "status": "COMPLETED",
    "entry": entry,
    "launch_tested": True,
    "entry_had_exec_bit": exec_bit,
    "only_sh_not_doubleclickable": only_sh == "true",
    "finder_home_cwd_simulated": entry.lower().endswith(".command"),
    "unicode_space_path_tested": True,
    "gatekeeper_status": gk,
    "gatekeeper_detail": gkd,
    "otool_homebrew_leaks": bool(leaks),
    "run1_exit": exit1,
    "detected_port": port,
    "http_status": http_st,
    "screenshot_status": shot_st,
    "screenshot_dir": str(pathlib.Path(out_dir) / "screenshots") if shot_st not in ("NOT_APPLICABLE", "UI_HOOK_NOT_CONFIGURED") else "",
    "duplicate_launch_exit": dup_ex,
    "port_released_before_restart": port_rel == "true",
    "restart_exit": rst_ex,
    "out_dir": out_dir,
    "issues": issues,
}
(pathlib.Path(out_dir) / "local_report.json").write_text(json.dumps(rep, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(rep, ensure_ascii=False, indent=2))
PY
