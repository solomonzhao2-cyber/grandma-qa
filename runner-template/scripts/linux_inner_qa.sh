#!/usr/bin/env bash
# grandma-qa Linux cleanroom inner harness (v1.0.0)
# Single source of truth used by BOTH local Docker (run_linux_docker.sh)
# and cloud GitHub Actions (runner-template/.github/workflows/qa-linux.yml).
# Zero external dependencies: pure Bash + /proc + /dev/tcp inside bare ubuntu:24.04.
set -uo pipefail

STAGE_MODE="${QA_STAGE_MODE:-dir}"
REQ_ENTRY="${QA_ENTRY:-}"
TIMEOUT_SEC="${QA_TIMEOUT:-35}"
BASELINE_TAG="${QA_BASELINE:-ubuntu:24.04-minimal-nonroot}"
PLATFORM_TAG="${QA_PLATFORM:-linux/amd64}"
NET_MODE="${QA_NETWORK:-none}"
ZERO_TOKEN="${QA_ZERO_TOKEN:-false}"
HOST_UID="${QA_HOST_UID:-}"
HOST_GID="${QA_HOST_GID:-}"

json_esc() {
  local s="$1"
  s="$(printf '%s' "$s" | tr -d '\000-\010\013\014\016-\037')"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  s="${s//$'\n'/\\n}"
  s="${s//$'\r'/\\r}"
  s="${s//$'\t'/\\t}"
  printf '%s' "$s"
}

finalize_out_perms() {
  chmod -R a+rX /qa_out 2>/dev/null || true
  if [[ "$HOST_UID" =~ ^[0-9]+$ && "$HOST_GID" =~ ^[0-9]+$ ]]; then
    chown -R "${HOST_UID}:${HOST_GID}" /qa_out 2>/dev/null || true
  fi
}

TEST_BASE="/home/ubuntu/Grandma 测试 Test"
QA_HOME="/tmp/qa-home"
QA_LOGS="/tmp/qa-logs"
rm -rf "$TEST_BASE" "$QA_HOME" "$QA_LOGS"
mkdir -p "$TEST_BASE" "$QA_HOME" "$QA_LOGS" /qa_out
# Keep /qa_out root-owned (0755) while untrusted app runs as `ubuntu`
chmod 0755 /qa_out 2>/dev/null || true

if [[ "$STAGE_MODE" == "tar" ]]; then
  if ! tar -xf /qa_in/pkg_archive.tar -C "$TEST_BASE" 2>/qa_out/extract_err.log; then
    printf '{"status":"EXTRACT_FAILED","baseline":"%s","platform":"%s","network":"%s","issues":[{"severity":"P0","code":"LINUX_EXTRACT_FAILED","message":"Failed to extract tar archive inside clean Ubuntu 24.04 container"}]}\n' \
      "$(json_esc "$BASELINE_TAG")" "$(json_esc "$PLATFORM_TAG")" "$(json_esc "$NET_MODE")" > /qa_out/linux_report.json
    finalize_out_perms
    exit 0
  fi
else
  cp -a /qa_in/. "$TEST_BASE/"
fi

if ! id ubuntu >/dev/null 2>&1; then
  useradd -m -s /bin/bash ubuntu
fi
chown -R ubuntu:ubuntu "$TEST_BASE" "$QA_HOME" "$QA_LOGS"

# Resolve single top-level directory (ignoring __MACOSX and hidden junk)
APP_ROOT="$TEST_BASE"
mapfile -t TOP_ITEMS < <(find "$TEST_BASE" -mindepth 1 -maxdepth 1 ! -name '.*' ! -name '__MACOSX' | sort)
if [[ "${#TOP_ITEMS[@]}" -eq 1 && -d "${TOP_ITEMS[0]}" ]]; then
  APP_ROOT="${TOP_ITEMS[0]}"
fi

LIMIT_REASON=""
if find "$APP_ROOT" -maxdepth 2 -iname '*.appimage' | grep -q .; then
  LIMIT_REASON="APPIMAGE_NO_FUSE_IN_CONTAINER"
elif [[ -f "$APP_ROOT/resources/app.asar" || -f "$APP_ROOT/chrome-sandbox" ]]; then
  LIMIT_REASON="GUI_ELECTRON_NOT_COVERED_IN_CONTAINER"
elif find "$APP_ROOT" -maxdepth 2 -iname '*.desktop' | grep -q .; then
  LIMIT_REASON="GUI_DESKTOP_NOT_COVERED_IN_CONTAINER"
fi

# Strict Linux-only entry selection (excludes shared libs, Electron helpers, Windows/macOS files, docs)
select_linux_entry() {
  local root="$1"
  local root_base root_low cand base low best="" best_score=999 score
  root_base="$(basename "$root")"
  root_low="${root_base,,}"
  while IFS= read -r cand; do
    [[ -z "$cand" || ! -f "$cand" ]] && continue
    base="$(basename "$cand")"
    low="${base,,}"
    [[ "$base" == .* ]] && continue
    case "$low" in
      *uninstall*|*remove*|*fix*|*firewall*|*repair*|*reset*) continue ;;
      *.bat|*.cmd|*.exe|*.dll|*.command|*.txt|*.md|*.json|*.yaml|*.yml|*.ini|*.cfg|*.log|*.html|*.htm) continue ;;
      *.so|*.so.[0-9]*|*.pak|*.node|*.bin|*.dat|chrome-sandbox|chrome_crashpad_handler|*crashpad*) continue ;;
    esac
    if [[ "$low" == *.sh || -x "$cand" ]]; then
      score=20
      if [[ "$low" == 01_* || "$low" == 00_start* || "$low" == start* || "$low" == run* || "$low" == launch* || "$base" == *启动* ]]; then
        score=0
      elif [[ "$low" == *.sh ]]; then
        score=10
      elif [[ "$low" == "$root_low" ]]; then
        score=15
      fi
      if (( score < best_score )); then
        best_score=$score
        best="$cand"
      fi
    fi
  done < <(find "$root" -mindepth 1 -maxdepth 1 -type f 2>/dev/null | LC_ALL=C sort)
  printf '%s' "$best"
}

TARGET_ENTRY=""
if [[ -n "$REQ_ENTRY" ]]; then
  if [[ -f "$APP_ROOT/$REQ_ENTRY" ]]; then
    TARGET_ENTRY="$APP_ROOT/$REQ_ENTRY"
  elif [[ -f "$TEST_BASE/$REQ_ENTRY" ]]; then
    TARGET_ENTRY="$TEST_BASE/$REQ_ENTRY"
  fi
else
  TARGET_ENTRY="$(select_linux_entry "$APP_ROOT")"
fi

get_listen_ports() {
  local f local_addr state hex_port
  for f in /proc/net/tcp /proc/net/tcp6; do
    [[ -r "$f" ]] || continue
    while read -r _ local_addr _ state _; do
      if [[ "$state" == "0A" ]]; then
        hex_port="${local_addr##*:}"
        echo $((16#$hex_port))
      fi
    done < <(tail -n +2 "$f")
  done | LC_ALL=C sort -u
}

probe_http() {
  local port="$1" status_line="" host
  for host in 127.0.0.1 ::1; do
    if exec 3<>"/dev/tcp/${host}/${port}" 2>/dev/null; then
      printf 'GET / HTTP/1.0\r\nHost: localhost\r\nConnection: close\r\n\r\n' >&3
      IFS= read -r -t 3 status_line <&3 || true
      exec 3>&-
      status_line="${status_line//$'\r'/}"
      printf '%s' "$status_line" | LC_ALL=C tr -cd '\040-\176'
      echo ""
      return 0
    fi
  done
  echo "TCP_CONNECT_FAILED"
}

session_alive() {
  local sid="$1" stat_f line rest state p_sid
  for stat_f in /proc/[0-9]*/stat; do
    [[ -r "$stat_f" ]] || continue
    line="$(cat "$stat_f" 2>/dev/null || true)"
    [[ -z "$line" ]] && continue
    rest="${line##*) }"
    read -r state _ _ p_sid _ <<< "$rest"
    if [[ "$p_sid" == "$sid" && "$state" != "Z" ]]; then
      return 0
    fi
  done
  return 1
}

kill_session() {
  local sid="$1" stat_f line rest p_pid p_sid
  kill -TERM -- "-$sid" 2>/dev/null || true
  for stat_f in /proc/[0-9]*/stat; do
    [[ -r "$stat_f" ]] || continue
    line="$(cat "$stat_f" 2>/dev/null || true)"
    [[ -z "$line" ]] && continue
    p_pid="${line%% *}"
    rest="${line##*) }"
    read -r _ _ _ p_sid _ <<< "$rest"
    [[ "$p_sid" == "$sid" ]] && kill -TERM "$p_pid" 2>/dev/null || true
  done
  sleep 2
  kill -KILL -- "-$sid" 2>/dev/null || true
  for stat_f in /proc/[0-9]*/stat; do
    [[ -r "$stat_f" ]] || continue
    line="$(cat "$stat_f" 2>/dev/null || true)"
    [[ -z "$line" ]] && continue
    p_pid="${line%% *}"
    rest="${line##*) }"
    read -r _ _ _ p_sid _ <<< "$rest"
    [[ "$p_sid" == "$sid" ]] && kill -KILL "$p_pid" 2>/dev/null || true
  done
}

if [[ -z "$TARGET_ENTRY" ]]; then
  NO_ENTRY_ISSUES='[{"severity":"P0","code":"LINUX_NO_ENTRY_FOUND","message":"No runnable Linux entry point found in package root inside container"}]'
  if [[ -n "$LIMIT_REASON" ]]; then
    NO_ENTRY_ISSUES="[{\"severity\":\"INFO\",\"code\":\"LINUX_CONTAINER_LIMIT\",\"message\":\"Package exceeds headless container coverage ($(json_esc "$LIMIT_REASON"))\"}]"
  fi
  cat <<JSON > /qa_out/linux_report.json
{
  "status": "NO_ENTRY_FOUND",
  "baseline": "$(json_esc "$BASELINE_TAG")",
  "platform": "$(json_esc "$PLATFORM_TAG")",
  "network": "$(json_esc "$NET_MODE")",
  "zero_token_isolated_job": $ZERO_TOKEN,
  "limit_reason": "$(json_esc "$LIMIT_REASON")",
  "entry": "",
  "issues": $NO_ENTRY_ISSUES
}
JSON
  finalize_out_perms
  exit 0
fi

EXEC_BIT="no"
[[ -x "$TARGET_ENTRY" ]] && EXEC_BIT="yes"
PORTS_BEFORE="$(get_listen_ports)"

# Single-quoted su body + setsid --fork recording true session PID AND real exit code (never re-runs run1)
launch_as_ubuntu() {
  local out_f="$1" err_f="$2" pid_f="$3" rc_f="$4"
  rm -f "$pid_f" "$rc_f"
  su -s /bin/bash ubuntu -- -c '
    cd "$1" || exit 1
    export HOME="$3"
    export LC_ALL=C.UTF-8
    export LANG=C.UTF-8
    export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    unset PYTHONHOME PYTHONPATH VIRTUAL_ENV CONDA_PREFIX NODE_PATH
    if [[ -x "$2" ]]; then
      setsid --fork /bin/bash -c '\''echo $$ > "$1"; ef="$2"; shift 2; "$@"; echo $? > "$ef"'\'' _ "$6" "$7" "$2" </dev/null >"$4" 2>"$5"
    else
      setsid --fork /bin/bash -c '\''echo $$ > "$1"; ef="$2"; shift 2; /bin/bash "$@"; echo $? > "$ef"'\'' _ "$6" "$7" "$2" </dev/null >"$4" 2>"$5"
    fi
  ' _ "$APP_ROOT" "$TARGET_ENTRY" "$QA_HOME" "$out_f" "$err_f" "$pid_f" "$rc_f"
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    if [[ -s "$pid_f" ]]; then
      tr -dc '0-9' < "$pid_f"
      return 0
    fi
    sleep 0.2
  done
  echo ""
}

kill_all_ubuntu() {
  local uid_num stat_f p_pid u_line
  uid_num="$(id -u ubuntu 2>/dev/null || echo 1000)"
  for stat_f in /proc/[0-9]*/status; do
    [[ -r "$stat_f" ]] || continue
    u_line="$(grep -m1 '^Uid:' "$stat_f" 2>/dev/null || true)"
    if [[ "$u_line" =~ ^Uid:[[:space:]]*${uid_num}[[:space:]] ]]; then
      p_pid="${stat_f#/proc/}"; p_pid="${p_pid%/status}"
      kill -KILL "$p_pid" 2>/dev/null || true
    fi
  done
}

RC1_FILE="$QA_LOGS/run1.rc"
PID1="$(launch_as_ubuntu "$QA_LOGS/run1_stdout.log" "$QA_LOGS/run1_stderr.log" "$QA_LOGS/run1.pid" "$RC1_FILE")"
EXIT1="RUNNING"
NEW_PORT=""
HTTP_LINE=""
EMU_SIGILL="false"

if [[ ! "$PID1" =~ ^[0-9]+$ ]]; then
  EXIT1="LAUNCH_FAILED"
else
  for ((i=0; i<TIMEOUT_SEC; i++)); do
    sleep 1
    PORTS_NOW="$(get_listen_ports)"
    while IFS= read -r p; do
      [[ -z "$p" ]] && continue
      if ! printf '%s\n' "$PORTS_BEFORE" | grep -qx "$p"; then
        NEW_PORT="$p"
        HTTP_LINE="$(probe_http "$NEW_PORT")"
        break 2
      fi
    done <<< "$PORTS_NOW"
    if ! session_alive "$PID1"; then
      EXIT1="EXITED_EARLY"
      break
    fi
  done
fi

if [[ "$EXIT1" == "EXITED_EARLY" ]]; then
  for _ in 1 2 3 4 5; do
    [[ -s "$RC1_FILE" ]] && break
    sleep 0.2
  done
  if [[ -s "$RC1_FILE" ]]; then
    EXIT1="$(tr -dc '0-9' < "$RC1_FILE")"
  fi
  if [[ "$EXIT1" == "132" ]]; then
    EMU_SIGILL="true"
    LIMIT_REASON="EMU_SIGILL_132_AVX_SUSPECTED"
  fi
fi

DUP_STATUS="SKIPPED"
RESTART_STATUS="SKIPPED"
PORT_RELEASED="true"
if [[ "$EXIT1" == "RUNNING" || -n "$NEW_PORT" ]]; then
  PID2="$(launch_as_ubuntu "$QA_LOGS/dup_stdout.log" "$QA_LOGS/dup_stderr.log" "$QA_LOGS/run2.pid" "$QA_LOGS/run2.rc")"
  sleep 4
  if [[ ! "$PID2" =~ ^[0-9]+$ ]] || ! session_alive "$PID2"; then
    DUP_STATUS="EXITED_ON_DUP"
  else
    DUP_STATUS="RUNNING_CONCURRENT"
    kill_session "$PID2"
  fi

  kill_session "$PID1"
  if [[ -n "$NEW_PORT" ]]; then
    PORT_RELEASED="false"
    for _ in 1 2 3 4 5 6; do
      if ! get_listen_ports | grep -qx "$NEW_PORT"; then
        PORT_RELEASED="true"
        break
      fi
      sleep 1
    done
  fi

  if [[ "$PORT_RELEASED" == "true" ]]; then
    PID3="$(launch_as_ubuntu "$QA_LOGS/restart_stdout.log" "$QA_LOGS/restart_stderr.log" "$QA_LOGS/run3.pid" "$QA_LOGS/run3.rc")"
    sleep 4
    if [[ "$PID3" =~ ^[0-9]+$ ]] && session_alive "$PID3"; then
      RESTART_STATUS="RUNNING_OK"
      kill_session "$PID3"
    else
      RESTART_STATUS="EXITED_ON_RESTART"
    fi
  else
    RESTART_STATUS="SKIPPED_PORT_NOT_RELEASED"
  fi
fi

kill_all_ubuntu

for lf in "$QA_LOGS"/*.log; do
  [[ -f "$lf" && ! -L "$lf" ]] && cp "$lf" "/qa_out/$(basename "$lf")" 2>/dev/null || true
done

if [[ -d "$APP_ROOT/logs" && ! -L "$APP_ROOT/logs" ]]; then
  mkdir -p /qa_out/app_logs
  while IFS= read -r lf; do
    [[ -f "$lf" && ! -L "$lf" ]] && cp "$lf" "/qa_out/app_logs/$(basename "$lf")" 2>/dev/null || true
  done < <(find "$APP_ROOT/logs" -maxdepth 2 -type f 2>/dev/null)
fi

ISSUES_JSON="[]"
add_issue_json() {
  local sev="$1" code="$2" msg="$3"
  local item
  item="{\"severity\":\"$(json_esc "$sev")\",\"code\":\"$(json_esc "$code")\",\"message\":\"$(json_esc "$msg")\"}"
  if [[ "$ISSUES_JSON" == "[]" ]]; then
    ISSUES_JSON="[$item]"
  else
    ISSUES_JSON="${ISSUES_JSON%]},$item]"
  fi
}

if [[ "$EXEC_BIT" == "no" ]]; then
  add_issue_json "P0" "LINUX_EXEC_BIT_MISSING" "Linux entry point lacks executable permission bit (+x); direct launch will fail with Permission denied"
fi
if [[ "$EXIT1" != "RUNNING" && "$EXIT1" != "0" && -z "$NEW_PORT" ]]; then
  if [[ -n "$LIMIT_REASON" ]]; then
    add_issue_json "INFO" "LINUX_CONTAINER_LIMIT" "Package hit headless container coverage limit ($LIMIT_REASON, exit=$EXIT1); not flagged as crash P0"
  else
    add_issue_json "P0" "LINUX_RUN_CRASHED" "Linux container first launch exited abnormally (exit=$EXIT1) with no listening port"
  fi
fi
if [[ -n "$NEW_PORT" && ( "$HTTP_LINE" == "TCP_CONNECT_FAILED" || "$HTTP_LINE" == *" 5"[0-9][0-9]* ) ]]; then
  add_issue_json "P0" "LINUX_HTTP_FAILED" "Service listened on port $NEW_PORT but HTTP probe failed ($HTTP_LINE)"
fi
if [[ "$PORT_RELEASED" != "true" ]]; then
  add_issue_json "P0" "LINUX_PORT_NOT_RELEASED" "Port $NEW_PORT was not released after shutdown; restarting will collide"
fi
if [[ "$RESTART_STATUS" != "RUNNING_OK" && "$RESTART_STATUS" != "SKIPPED" ]]; then
  add_issue_json "P0" "LINUX_RESTART_FAILED" "Linux container restart idempotency check failed ($RESTART_STATUS)"
fi

cat <<JSON > /qa_out/linux_report.json
{
  "status": "COMPLETED",
  "baseline": "$(json_esc "$BASELINE_TAG")",
  "platform": "$(json_esc "$PLATFORM_TAG")",
  "network": "$(json_esc "$NET_MODE")",
  "zero_token_isolated_job": $ZERO_TOKEN,
  "unicode_space_path_tested": true,
  "non_root_user": "ubuntu",
  "entry": "$(json_esc "$TARGET_ENTRY")",
  "entry_had_exec_bit": "$EXEC_BIT",
  "run1_exit": "$(json_esc "$EXIT1")",
  "detected_port": "$(json_esc "$NEW_PORT")",
  "http_probe_line": "$(json_esc "$HTTP_LINE")",
  "duplicate_launch_status": "$(json_esc "$DUP_STATUS")",
  "port_released_before_restart": $PORT_RELEASED,
  "restart_status": "$(json_esc "$RESTART_STATUS")",
  "emu_sigill_suspected": $EMU_SIGILL,
  "limit_reason": "$(json_esc "$LIMIT_REASON")",
  "issues": $ISSUES_JSON
}
JSON
finalize_out_perms
