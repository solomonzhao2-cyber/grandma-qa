#!/usr/bin/env bash
# grandma-qa Tier 2 Cloud Engine (v1.0.0): GitHub-hosted Windows VM & Linux x86_64 Docker VM
# - Requires explicit GRANDMA_QA_REPO env var or --repo <owner/private-repo> (zero personal defaults)
# - Enforces PRIVATE repository visibility + presence of target grandma-qa workflow (prevents accidental target of business repos)
# - Mandatory --yes opt-in gate; pure ASCII upload name; immediate artifact/release/run purge
set -euo pipefail

PKG=""
TARGET_OS="windows"
ENTRY=""
SILENT_ARGS=""
REPO="${GRANDMA_QA_REPO:-}"
OUT_DIR=""
CONFIRMED="false"
ALLOW_LARGE="false"
MAX_MB=500
WATCH_TIMEOUT_SEC="${GRANDMA_QA_WATCH_TIMEOUT:-900}"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --os) TARGET_OS="$2"; shift 2 ;;
    --entry) ENTRY="$2"; shift 2 ;;
    --silent-args) SILENT_ARGS="$2"; shift 2 ;;
    --repo) REPO="$2"; shift 2 ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --watch-timeout) WATCH_TIMEOUT_SEC="$2"; shift 2 ;;
    --yes) CONFIRMED="true"; shift ;;
    --allow-large) ALLOW_LARGE="true"; shift ;;
    *)
      if [[ -z "$PKG" ]]; then PKG="$1"; shift; else echo "Unknown arg: $1" >&2; exit 2; fi
      ;;
  esac
done

if [[ -z "$PKG" || ! -e "$PKG" ]]; then
  echo "Usage: $0 <package_path> --os windows|linux --repo <owner/private-runner-repo> [--entry relpath] [--silent-args args] [--out-dir dir] --yes" >&2
  exit 2
fi

if [[ -z "$REPO" ]]; then
  echo "[BLOCKED] Runner repository not configured. Set GRANDMA_QA_REPO=<owner>/<private-repo> or pass --repo." >&2
  echo "See runner-template/README.md for 3-step setup of your own private GitHub Actions runner repo." >&2
  exit 2
fi

if [[ "$CONFIRMED" != "true" ]]; then
  echo "[BLOCKED] Cloud upload requires explicit user confirmation (--yes). Show package summary & privacy scan to user first." >&2
  exit 3
fi

if [[ "$TARGET_OS" != "windows" && "$TARGET_OS" != "linux" ]]; then
  echo "[ERROR] --os must be windows or linux, got: $TARGET_OS" >&2
  exit 2
fi

if ! command -v gh >/dev/null 2>&1 || ! gh auth status >/dev/null 2>&1; then
  echo "[ERROR] GitHub CLI (gh) not installed or not authenticated. Run 'gh auth login' with repo + workflow scopes." >&2
  exit 2
fi

# Privacy gate 1: refuse uploading to non-PRIVATE repositories
REPO_VIS="$(gh repo view "$REPO" --json visibility --jq .visibility 2>/dev/null || echo "UNKNOWN")"
if [[ "$REPO_VIS" != "PRIVATE" ]]; then
  echo "[BLOCKED] Runner repository '$REPO' visibility is '$REPO_VIS' (must be PRIVATE to protect package artifacts)." >&2
  exit 3
fi

# Safety gate 2: confirm target repo actually contains the grandma-qa workflow (prevents accidentally targeting an unrelated business repo)
WF_FILE="qa-${TARGET_OS}.yml"
if ! gh api "repos/${REPO}/contents/.github/workflows/${WF_FILE}" >/dev/null 2>&1; then
  echo "[BLOCKED] Repository '$REPO' does not contain .github/workflows/${WF_FILE}. Refusing to touch an unconfigured repository." >&2
  echo "See runner-template/README.md to initialize your private grandma-qa runner repo." >&2
  exit 3
fi

PKG_ABS="$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).expanduser().resolve())' "$PKG")"
WORK_BASE="$(mktemp -d /tmp/grandma-qa-cloud-work-XXXXXX)"
if [[ -z "$OUT_DIR" ]]; then
  OUT_DIR="$(mktemp -d /tmp/grandma-qa-cloud-out-XXXXXX)"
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
    echo "[BLOCKED] --out-dir ($OUT_DIR) must be empty or non-existent to prevent gh download conflicts or stale evidence mixing." >&2
    exit 3
  fi
  mkdir -p "$OUT_DIR"
  OUT_DIR="$OUT_ABS"
fi

RUN_UUID="$(python3 -c 'import uuid; print(uuid.uuid4().hex[:12])')"
TAG="qa-$(date -u +%Y%m%d%H%M%S)-${RUN_UUID}"
RELEASE_CREATED="false"
ACTIVE_RUN_ID=""

cleanup() {
  if [[ "$RELEASE_CREATED" == "true" ]]; then
    gh release delete "$TAG" --repo "$REPO" --yes >/dev/null 2>&1 || true
  fi
  if [[ -n "$ACTIVE_RUN_ID" ]]; then
    gh run cancel "$ACTIVE_RUN_ID" --repo "$REPO" >/dev/null 2>&1 || true
    for aid in $(gh api "repos/${REPO}/actions/runs/${ACTIVE_RUN_ID}/artifacts" --jq '.artifacts[].id' 2>/dev/null || true); do
      gh api -X DELETE "repos/${REPO}/actions/artifacts/${aid}" >/dev/null 2>&1 || true
    done
  fi
  rm -rf "$WORK_BASE"
}
trap cleanup EXIT

# 1. Classify package & stage as pure ASCII safe upload file
ORIG_NAME="$(basename "$PKG_ABS")"
LOW_NAME="$(echo "$ORIG_NAME" | tr '[:upper:]' '[:lower:]')"
UPLOAD_FILE=""
PACKAGE_KIND=""
SAFE_ASSET=""

if [[ -d "$PKG_ABS" ]]; then
  PACKAGE_KIND="zip"
  SAFE_ASSET="pkg-${RUN_UUID}.zip"
  UPLOAD_FILE="$WORK_BASE/$SAFE_ASSET"
  python3 - "$PKG_ABS" "$UPLOAD_FILE" <<'PY'
import os, pathlib, shutil, stat, sys, zipfile
src = pathlib.Path(sys.argv[1])
dst = pathlib.Path(sys.argv[2])
root_name = src.name
with zipfile.ZipFile(dst, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for dp, dns, fns in os.walk(src, followlinks=False):
        dp_path = pathlib.Path(dp)
        rel_dp = dp_path.relative_to(src).as_posix()
        dir_arc = root_name + "/" if rel_dp == "." else f"{root_name}/{rel_dp}/"
        st_d = dp_path.lstat()
        zi_d = zipfile.ZipInfo(dir_arc)
        zi_d.create_system = 3
        zi_d.external_attr = ((st_d.st_mode & 0xFFFF) << 16) | 0x10
        if not dir_arc.isascii():
            zi_d.flag_bits |= 0x0800
        zf.writestr(zi_d, b"")

        real_dns = []
        for d in sorted(dns):
            p_d = dp_path / d
            if p_d.is_symlink():
                rel_s = f"{root_name}/{p_d.relative_to(src).as_posix()}"
                zi_s = zipfile.ZipInfo(rel_s)
                zi_s.create_system = 3
                zi_s.external_attr = (stat.S_IFLNK | 0o777) << 16
                if not rel_s.isascii():
                    zi_s.flag_bits |= 0x0800
                zf.writestr(zi_s, os.readlink(p_d).encode("utf-8"))
            else:
                real_dns.append(d)
        dns[:] = real_dns

        for fn in sorted(fns):
            p = dp_path / fn
            rel = f"{root_name}/{p.relative_to(src).as_posix()}"
            st = p.lstat()
            zi = zipfile.ZipInfo(rel)
            zi.create_system = 3
            if not rel.isascii():
                zi.flag_bits |= 0x0800
            if stat.S_ISLNK(st.st_mode):
                zi.external_attr = (stat.S_IFLNK | 0o777) << 16
                zf.writestr(zi, os.readlink(p).encode("utf-8"))
            elif stat.S_ISREG(st.st_mode):
                zi.compress_type = zipfile.ZIP_DEFLATED
                zi.external_attr = (st.st_mode & 0xFFFF) << 16
                with zf.open(zi, "w", force_zip64=True) as dst_f, p.open("rb") as src_f:
                    shutil.copyfileobj(src_f, dst_f, 1024 * 1024)
PY
elif [[ "$LOW_NAME" == *.zip ]]; then
  PACKAGE_KIND="zip"
  SAFE_ASSET="pkg-${RUN_UUID}.zip"
  UPLOAD_FILE="$WORK_BASE/$SAFE_ASSET"
  cp "$PKG_ABS" "$UPLOAD_FILE"
elif [[ "$LOW_NAME" == *.tar.gz || "$LOW_NAME" == *.tgz ]]; then
  PACKAGE_KIND="tar_gz"
  SAFE_ASSET="pkg-${RUN_UUID}.tar.gz"
  UPLOAD_FILE="$WORK_BASE/$SAFE_ASSET"
  cp "$PKG_ABS" "$UPLOAD_FILE"
elif [[ "$LOW_NAME" == *.tar.xz || "$LOW_NAME" == *.tar.bz2 ]]; then
  PACKAGE_KIND="tar_xz"
  EXT_TAIL="${LOW_NAME##*.}"
  SAFE_ASSET="pkg-${RUN_UUID}.tar.${EXT_TAIL}"
  UPLOAD_FILE="$WORK_BASE/$SAFE_ASSET"
  cp "$PKG_ABS" "$UPLOAD_FILE"
elif [[ "$LOW_NAME" == *.tar ]]; then
  PACKAGE_KIND="tar_gz"
  SAFE_ASSET="pkg-${RUN_UUID}.tar"
  UPLOAD_FILE="$WORK_BASE/$SAFE_ASSET"
  cp "$PKG_ABS" "$UPLOAD_FILE"
elif [[ "$LOW_NAME" == *.exe ]]; then
  if [[ -n "$SILENT_ARGS" ]]; then
    PACKAGE_KIND="exe_installer"
  else
    PACKAGE_KIND="portable_exe"
  fi
  SAFE_ASSET="pkg-${RUN_UUID}.exe"
  UPLOAD_FILE="$WORK_BASE/$SAFE_ASSET"
  cp "$PKG_ABS" "$UPLOAD_FILE"
elif [[ "$LOW_NAME" == *.msi ]]; then
  PACKAGE_KIND="exe_installer"
  SAFE_ASSET="pkg-${RUN_UUID}.msi"
  UPLOAD_FILE="$WORK_BASE/$SAFE_ASSET"
  cp "$PKG_ABS" "$UPLOAD_FILE"
elif [[ "$LOW_NAME" == *.html || "$LOW_NAME" == *.htm ]]; then
  PACKAGE_KIND="single_html"
  SAFE_ASSET="pkg-${RUN_UUID}.html"
  UPLOAD_FILE="$WORK_BASE/$SAFE_ASSET"
  cp "$PKG_ABS" "$UPLOAD_FILE"
else
  echo "[ERROR] Unsupported package format for cloud QA: $ORIG_NAME (use .zip, .tar.gz, .tar.xz, .exe, .msi, .html, or directory)" >&2
  exit 2
fi

if [[ "$TARGET_OS" == "linux" && "$PACKAGE_KIND" != "zip" && "$PACKAGE_KIND" != "tar_gz" && "$PACKAGE_KIND" != "tar_xz" ]]; then
  echo "[ERROR] Cloud Linux QA only supports .zip / .tar(.gz/.xz/.bz2) / directory, got: $PACKAGE_KIND ($ORIG_NAME)" >&2
  exit 2
fi
if [[ "$TARGET_OS" == "windows" && "$PACKAGE_KIND" != "zip" && "$PACKAGE_KIND" != "portable_exe" && "$PACKAGE_KIND" != "exe_installer" && "$PACKAGE_KIND" != "single_html" ]]; then
  echo "[ERROR] Cloud Windows QA only supports .zip / .exe / .msi / .html / directory, got: $PACKAGE_KIND ($ORIG_NAME)" >&2
  exit 2
fi

SIZE_BYTES="$(stat -f%z "$UPLOAD_FILE" 2>/dev/null || stat -c%s "$UPLOAD_FILE")"
SIZE_MB=$(( (SIZE_BYTES + 1048575) / 1048576 ))
if (( SIZE_MB > MAX_MB )) && [[ "$ALLOW_LARGE" != "true" ]]; then
  echo "[BLOCKED] Package size is ${SIZE_MB}MB (> ${MAX_MB}MB limit). Pass --allow-large after confirming slow upload/timeout risk." >&2
  exit 3
fi

# 2. Sweep ONLY grandma-qa prefixed orphan draft releases, artifacts, and completed runs older than 1 hour
python3 - "$REPO" <<'PY' || true
import datetime, json, subprocess, sys
repo = sys.argv[1]
now = datetime.datetime.now(datetime.timezone.utc)
proc = subprocess.run(
    ["gh", "release", "list", "--repo", repo, "--limit", "50", "--json", "tagName,isDraft,createdAt"],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
)
if proc.returncode == 0 and proc.stdout.strip():
    for rel in json.loads(proc.stdout):
        tag = rel.get("tagName", "")
        if not rel.get("isDraft") or not tag.startswith("qa-"):
            continue
        ts = datetime.datetime.fromisoformat(rel["createdAt"].replace("Z", "+00:00"))
        if (now - ts).total_seconds() > 3600:
            subprocess.run(["gh", "release", "delete", tag, "--repo", repo, "--yes"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

aproc = subprocess.run(
    ["gh", "api", f"repos/{repo}/actions/artifacts?per_page=50"],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
)
if aproc.returncode == 0 and aproc.stdout.strip():
    for art in json.loads(aproc.stdout).get("artifacts", []):
        name = art.get("name", "")
        if not name.startswith(("qa-in-", "grandma-qa-")):
            continue
        ts = datetime.datetime.fromisoformat(art["created_at"].replace("Z", "+00:00"))
        if (now - ts).total_seconds() > 3600:
            subprocess.run(["gh", "api", "-X", "DELETE", f"repos/{repo}/actions/artifacts/{art['id']}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

rproc = subprocess.run(
    ["gh", "run", "list", "--repo", repo, "--limit", "30", "--json", "databaseId,displayTitle,status,createdAt"],
    stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True
)
if rproc.returncode == 0 and rproc.stdout.strip():
    for run in json.loads(rproc.stdout):
        title = run.get("displayTitle", "")
        if not title.startswith("grandma-qa-") or run.get("status") != "completed":
            continue
        ts = datetime.datetime.fromisoformat(run["createdAt"].replace("Z", "+00:00"))
        if (now - ts).total_seconds() > 3600:
            subprocess.run(["gh", "run", "delete", str(run["databaseId"]), "--repo", repo], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
PY

# 3. Create Draft Release & upload ASCII-safe asset
echo "[grandma-qa] Creating ephemeral draft release $TAG (asset=$SAFE_ASSET, orig=$ORIG_NAME, ${SIZE_MB}MB)..."
RELEASE_CREATED="true"
gh release create "$TAG" "$UPLOAD_FILE" \
  --repo "$REPO" \
  --draft \
  --title "QA $RUN_UUID" \
  --notes "Ephemeral grandma-qa package upload; auto-deleted immediately after download." >/dev/null

# 4. Trigger workflow
echo "[grandma-qa] Triggering $WF_FILE (uuid=$RUN_UUID, kind=$PACKAGE_KIND)..."
gh workflow run "$WF_FILE" \
  --repo "$REPO" \
  -f "release_tag=$TAG" \
  -f "asset_name=$SAFE_ASSET" \
  -f "orig_name=$ORIG_NAME" \
  -f "run_uuid=$RUN_UUID" \
  -f "package_kind=$PACKAGE_KIND" \
  -f "entry=$ENTRY" \
  -f "silent_args=$SILENT_ARGS" >/dev/null

# 5. Locate exact run_id by matching run_uuid in displayTitle
RUN_ID=""
for _ in $(seq 1 30); do
  RUN_ID="$(gh run list --repo "$REPO" --workflow "$WF_FILE" --limit 15 --json databaseId,displayTitle \
    --jq ".[] | select(.displayTitle | contains(\"$RUN_UUID\")) | .databaseId" | head -n 1 || true)"
  if [[ -n "$RUN_ID" ]]; then
    break
  fi
  sleep 2
done

if [[ -z "$RUN_ID" ]]; then
  echo "[ERROR] Could not locate triggered workflow run for uuid=$RUN_UUID" >&2
  exit 1
fi

ACTIVE_RUN_ID="$RUN_ID"
echo "[grandma-qa] Watching cloud run $RUN_ID (timeout=${WATCH_TIMEOUT_SEC}s)..."
WATCH_RC=0
WATCH_TIMED_OUT="false"
python3 - "$RUN_ID" "$REPO" "$WATCH_TIMEOUT_SEC" <<'PY' || WATCH_RC=$?
import os, signal, subprocess, sys
run_id, repo, timeout_s = sys.argv[1], sys.argv[2], int(sys.argv[3])
proc = subprocess.Popen(
    ["gh", "run", "watch", run_id, "--repo", repo, "--exit-status"],
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    start_new_session=True,
)
try:
    sys.exit(proc.wait(timeout=timeout_s))
except subprocess.TimeoutExpired:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    sys.exit(124)
PY
if [[ "$WATCH_RC" -eq 124 ]]; then
  WATCH_TIMED_OUT="true"
  echo "[WARN] gh run watch timed out after ${WATCH_TIMEOUT_SEC}s; cancelling cloud run $RUN_ID..." >&2
  gh run cancel "$RUN_ID" --repo "$REPO" >/dev/null 2>&1 || true
fi

# 6. Download ONLY the QA output evidence artifact into fresh temp subdir first
OUT_ART_NAME="grandma-qa-${TARGET_OS/windows/win}-${RUN_UUID}"
echo "[grandma-qa] Downloading evidence artifact $OUT_ART_NAME from run $RUN_ID..."
DL_OK="true"
DL_STAGE="$WORK_BASE/dl_out"
mkdir -p "$DL_STAGE"
if gh run download "$RUN_ID" --repo "$REPO" --name "$OUT_ART_NAME" --dir "$DL_STAGE" >/dev/null 2>&1; then
  find "$DL_STAGE" -type l -delete 2>/dev/null || true
  cp -R "$DL_STAGE/." "$OUT_DIR/" 2>/dev/null || DL_OK="false"
else
  DL_OK="false"
fi

# 7. Immediately purge ALL cloud Artifacts for this run, Draft Release (if any), and Run logs
ART_IDS="$(gh api "repos/${REPO}/actions/runs/${RUN_ID}/artifacts" --jq '.artifacts[].id' 2>/dev/null || true)"
ART_PURGED=0
for aid in $ART_IDS; do
  if gh api -X DELETE "repos/${REPO}/actions/artifacts/${aid}" >/dev/null 2>&1; then
    ART_PURGED=$((ART_PURGED + 1))
  fi
done

gh release delete "$TAG" --repo "$REPO" --yes >/dev/null 2>&1 || true
RELEASE_CREATED="false"

RUN_DELETED="false"
for _ in 1 2 3; do
  if gh run delete "$RUN_ID" --repo "$REPO" >/dev/null 2>&1; then
    RUN_DELETED="true"
    break
  fi
  sleep 2
done
ACTIVE_RUN_ID=""

python3 - "$OUT_DIR" "$REPO" "$WF_FILE" "$RUN_UUID" "$RUN_ID" "$WATCH_RC" "$WATCH_TIMED_OUT" "$DL_OK" "$ART_PURGED" "$RUN_DELETED" "$PACKAGE_KIND" "$SIZE_MB" "$ORIG_NAME" <<'PY'
import json, pathlib, sys
out_dir, repo, wf, uuid_, run_id, rc, timed_out, dl_ok, art_p, run_del, kind, size_mb, orig_name = sys.argv[1:14]
meta = {
    "repo": repo,
    "workflow": wf,
    "orig_name": orig_name,
    "run_uuid": uuid_,
    "run_id": run_id,
    "workflow_exit_code": int(rc),
    "watch_timed_out": timed_out == "true",
    "artifact_downloaded": dl_ok == "true",
    "cloud_artifacts_purged": int(art_p),
    "cloud_run_deleted": run_del == "true",
    "package_kind": kind,
    "uploaded_size_mb": int(size_mb),
    "out_dir": out_dir,
}
(pathlib.Path(out_dir) / "cloud_meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
print(json.dumps(meta, ensure_ascii=False, indent=2))
PY
if [[ "$WATCH_TIMED_OUT" == "true" ]]; then
  echo "[ERROR] Cloud QA run $RUN_ID exceeded ${WATCH_TIMEOUT_SEC}s watch timeout and was cancelled." >&2
  exit 124
fi
if [[ "$DL_OK" != "true" ]]; then
  echo "[ERROR] Failed to download QA evidence artifact ($OUT_ART_NAME) from cloud run $RUN_ID." >&2
  exit 1
fi
