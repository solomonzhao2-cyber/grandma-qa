#!/usr/bin/env python3
"""
grandma-qa Stage A: Deterministic zero-dependency static package inspector (v1.0.0).
Inspects .zip, .tar.*, .dmg, .pkg, .exe, .msi, .AppImage, single .html, or delivery
directories without mutating the original artifact.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import lzma
import os
import pathlib
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile
import zlib

# Dirs skipped for dev-path / LAN-IP / vendor script noise (NEVER skipped for secret scanning!)
SKIP_VENDOR_DIRS = {
    ".git",
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "site-packages",
    "wheels",
    "runtime",
    "_internal",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
}

TEXT_EXTENSIONS = {
    ".py", ".sh", ".bash", ".zsh", ".command", ".bat", ".cmd", ".ps1",
    ".js", ".mjs", ".cjs", ".ts", ".json", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".conf", ".txt", ".md", ".html", ".htm", ".css",
    ".env", ".properties", ".xml", ".dockerfile", ".pem", ".key", ".crt",
}

DOC_EXTENSIONS = {".md", ".txt", ".rst"}

ENV_WHITELIST_NAMES = {
    ".env.example", ".env.sample", ".env.template", ".env.default", ".env.dist",
}

SENSITIVE_KEY_FILENAMES = {
    "id_rsa", "id_ed25519", "id_ecdsa", "id_dsa", "credentials", "credentials.json",
}

SECRET_PATTERNS = [
    ("OPENAI_OR_API_KEY", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("STRIPE_LIVE_KEY", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("GITHUB_PAT", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{16,}\b")),
    ("AWS_ACCESS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY_PEM", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----\r?\n[A-Za-z0-9+/=]{16,}")),
    ("DB_CONN_STRING", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp)://[^/\s:@\"']+:([^/\s@\"']{4,})@[^/\s\"']+")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}\b")),
    ("NPMRC_AUTH_TOKEN", re.compile(r"(?m)(?://[^/\s]+/:_authToken\s*=\s*|^\s*_authToken\s*=\s*|^\s*_auth\s*=\s*)([A-Za-z0-9_./+=-]{12,})")),
]

AWS_EXAMPLE_KEYS = {"AKIAIOSFODNN7EXAMPLE"}
JWT_EXAMPLE_SIGS = {"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"}
OPENAI_PLACEHOLDER_HINTS = ("your", "example", "placeholder", "sample", "dummy", "test", "xxx", "fake", "token", "here")
CRED_PLACEHOLDER_HINTS = ("pass", "password", "your", "example", "placeholder", "changeme", "secret", "dummy", "test", "xxx", "fake", "sample", "${", "{{", "<", ">", "****")
CLT_SHIM_CMD_PATTERN = re.compile(
    r"(?:^|[;&|(!`]\s*|\b(?:then|do|else|exec|nohup|env)\s+)"
    r"(?:/usr/bin/(?:env\s+)?)?(python3?|pip3?|git|make|cc|clang)(?=\s|$|[;)&|])"
)
CLT_SHEBANG_PATTERN = re.compile(r"^#!\s*/usr/bin/(?:env\s+)?(python3?|git)\b")

DEV_PATH_PATTERNS = [
    re.compile(r"/Users/(?!Shared/)[^/\s\"'<>|]+/"),
    re.compile(r"/home/(?!runner/|ubuntu/|codespace/|vscode/)[^/\s\"'<>|]+/"),
    re.compile(r"[A-Za-z]:(?:\\\\|\\|/)Users(?:\\\\|\\|/)(?!Public(?:\\\\|\\|/|$))[^\\/\s\"'<>|]+(?:\\\\|\\|/)"),
]


def link_escapes_archive(member_name: str, link: str, is_hardlink: bool) -> bool:
    """Return True only if symlink/hardlink resolves outside archive root or is absolute/drive-qualified."""
    norm_lt = link.replace("\\", "/")
    if norm_lt.startswith("/") or re.match(r"^[A-Za-z]:/", norm_lt):
        return True
    base_dir = "" if is_hardlink else posixpath.dirname(member_name.rstrip("/"))
    resolved = posixpath.normpath(posixpath.join(base_dir, norm_lt))
    return resolved == ".." or resolved.startswith("../")

LAN_IP_PATTERN = re.compile(
    r"\b(?:192\.168\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)

ILLEGAL_WIN_CHARS = set('<>:"|?*')
WIN_RESERVED_DEVICE_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
}
MAX_READ_BYTES = 1024 * 1024  # 1MB hard cap for safe static reads


def safe_read_regular_file(path: pathlib.Path, max_bytes: int = MAX_READ_BYTES) -> bytes:
    """Safely read at most max_bytes from a regular file without following symlinks or blocking on FIFOs."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), flags)
    except OSError:
        return b""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return b""
        chunks = []
        remaining = max_bytes
        while remaining > 0:
            data = os.read(fd, min(65536, remaining))
            if not data:
                break
            chunks.append(data)
            remaining -= len(data)
        return b"".join(chunks)
    except OSError:
        return b""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def compute_sha256(path: pathlib.Path) -> str:
    """Deterministic SHA256 digest; for directories includes file mode bits, regular contents, and dir/file symlinks."""
    h = hashlib.sha256()
    if path.is_file() and not path.is_symlink():
        with path.open("rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    rows: list[str] = []
    for dp, dns, fns in os.walk(path, followlinks=False):
        # Record symlinked subdirectories too and avoid descending into them
        real_dns = []
        for d in sorted(dns):
            dp_child = pathlib.Path(dp) / d
            rel_d = dp_child.relative_to(path).as_posix()
            st_d = dp_child.lstat()
            if stat.S_ISLNK(st_d.st_mode):
                rows.append(f"DSYM:{rel_d}->{os.readlink(dp_child)}")
            else:
                rows.append(f"DIR:{rel_d}:{st_d.st_mode & 0o7777:04o}")
                real_dns.append(d)
        dns[:] = real_dns

        for fn in sorted(fns):
            p = pathlib.Path(dp) / fn
            rel = p.relative_to(path).as_posix()
            st = p.lstat()
            if stat.S_ISLNK(st.st_mode):
                rows.append(f"SYM:{rel}->{os.readlink(p)}")
            elif stat.S_ISREG(st.st_mode):
                try:
                    fh = hashlib.sha256()
                    with p.open("rb") as f:
                        while True:
                            chunk = f.read(65536)
                            if not chunk:
                                break
                            fh.update(chunk)
                    rows.append(f"FILE:{rel}:{st.st_mode & 0o7777:04o}:{fh.hexdigest()}")
                except OSError as e:
                    rows.append(f"ERR:{rel}:{e.errno}")
            else:
                rows.append(f"SPEC:{rel}:{st.st_mode:06o}")

    for row in rows:
        h.update((row + "\n").encode("utf-8"))
    return h.hexdigest()


def total_size_bytes(path: pathlib.Path) -> int:
    if path.is_file() and not path.is_symlink():
        return path.stat().st_size
    total = 0
    for dp, _, fns in os.walk(path, followlinks=False):
        for fn in fns:
            p = pathlib.Path(dp) / fn
            try:
                st = p.lstat()
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
            except OSError:
                pass
    return total


def detect_package_kind(path: pathlib.Path) -> str:
    if path.is_dir():
        return "directory"
    name = path.name.lower()
    if name.endswith(".zip"):
        return "zip"
    if name.endswith((".tar.gz", ".tgz", ".tar.xz", ".tar.bz2", ".tar")):
        return "tar_gz"
    if name.endswith(".dmg"):
        return "dmg"
    if name.endswith((".pkg", ".mpkg")):
        return "mac_installer"
    if name.endswith((".exe", ".msi")):
        return "exe_installer"
    if name.endswith((".appimage", ".deb", ".rpm")):
        return "linux_installer"
    if name.endswith((".html", ".htm")):
        return "single_html"
    if name.endswith((".7z", ".rar")):
        return "unsupported_archive"
    return "other_file"


def strip_dot_slash_prefix(name: str) -> str:
    """Strip ONLY leading './' prefixes (never character-set lstrip which eats '.env' / '../' / '/')."""
    while name.startswith("./"):
        name = name[2:]
    return name


def is_binary_bytes(data: bytes) -> bool:
    return b"\x00" in data[:4096]


def path_in_vendor_dir(rel_path: str) -> bool:
    parts = rel_path.split("/")
    parent_parts = parts[:-1]
    if any(part in SKIP_VENDOR_DIRS for part in parent_parts):
        return True
    # Also recognize embedded Python stdlib paths like `_system/py/Lib/...` or `python312/Lib/...`
    for i in range(len(parent_parts) - 1):
        cur = parent_parts[i].lower()
        nxt = parent_parts[i + 1].lower()
        if nxt == "lib" and (cur == "py" or cur.startswith("python")):
            return True
    return False


def find_hardcoded_lan_ip(text_s: str) -> str:
    """Return first suspicious hardcoded LAN host IP, ignoring comment lines, CIDR subnets, and UDP broadcast probe addresses."""
    for raw_ln in text_s.splitlines():
        ln = raw_ln.strip()
        if not ln or ln.startswith(("#", "//", "/*", "*", "rem ", "REM ", "--")):
            continue
        for m in LAN_IP_PATTERN.finditer(ln):
            ip = m.group(0)
            after = ln[m.end():]
            # Ignore CIDR subnet expressions like 10.100.0.0/16
            if after.startswith("/") and len(after) > 1 and after[1].isdigit():
                continue
            # Ignore broadcast / network / UDP route-probe fallback addresses (e.g. 10.255.255.255, 192.168.255.255, 10.0.0.0)
            if ip.endswith((".255.255", ".0.0", ".255")):
                continue
            return ip
    return ""


def is_guide_filename(name: str) -> bool:
    low = name.lower()
    if low.startswith("00_") and low.endswith((".txt", ".md")):
        return True
    if low == "readme" or (low.startswith("readme") and low.endswith((".txt", ".md"))):
        return True
    if any(k in name for k in ("说明", "指南", "使用", "必看", "先看")) and low.endswith((".txt", ".md")):
        return True
    return False


def is_entry_candidate(name: str, is_dir: bool = False, target: str = "multi", has_exec_bit: bool = False) -> bool:
    low = name.lower()
    if any(bad in low for bad in ("uninstall", "remove", "fix", "firewall", "repair", "reset")):
        return False
    if is_dir:
        return low.endswith((".app", ".pkg", ".mpkg"))
    if low.endswith((".bat", ".cmd", ".command", ".sh", ".exe", ".msi", ".pkg", ".mpkg", ".appimage")):
        return True
    if target == "web_static" and low.endswith((".html", ".htm")):
        return True
    # Support extensionless native executable binaries (e.g. Go/Rust/PyInstaller single-file Linux/macOS binary)
    if has_exec_bit and "." not in name and target in ("linux", "macos", "multi"):
        return True
    return False


def entry_priority_key(name: str) -> tuple:
    low = name.lower()
    tier = 4
    if low.startswith(("01_", "00_start", "start", "run", "launch")) or any(k in name for k in ("启动", "点我", "运行")):
        tier = 0
    elif low == "index.html":
        tier = 0
    elif low.endswith((".bat", ".command", ".sh", ".app")):
        tier = 1
    elif low.endswith((".exe", ".msi", ".pkg", ".mpkg", ".appimage")):
        tier = 2
    elif low.endswith((".html", ".htm")):
        tier = 3
    return (tier, len(name), low)


def shell_syntax_check(content: bytes, target: str, is_command_script: bool = False) -> tuple[str | None, str]:
    """Check shell syntax respecting shebang (sh / zsh / bash); skip on Windows to avoid WSL stub false errors."""
    if sys.platform == "win32":
        return (None, "skipped_on_windows")
    first_line = content.splitlines()[0].decode("utf-8", errors="ignore").strip() if content else ""
    bash_bin = "/bin/bash" if (sys.platform == "darwin" and os.path.exists("/bin/bash")) else "bash"
    shell_cmd = [bash_bin, "-n"]
    shell_label = "bash"
    if first_line.startswith("#!"):
        low_sb = first_line.lower()
        if "zsh" in low_sb and shutil.which("zsh"):
            shell_cmd = ["zsh", "-n"]
            shell_label = "zsh"
        elif low_sb.endswith("/sh") or " sh" in low_sb:
            shell_cmd = ["/bin/sh" if os.path.exists("/bin/sh") else "sh", "-n"]
            shell_label = "sh"
        elif "python" in low_sb or "node" in low_sb or "perl" in low_sb:
            return (None, "non_shell")
    if not os.path.exists(shell_cmd[0]) and not shutil.which(shell_cmd[0]):
        return (None, shell_label)
    proc = subprocess.run(shell_cmd, input=content, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        if target in ("linux", "multi") and not is_command_script and sys.platform == "darwin" and shell_label == "bash":
            return (f"[macOS bash 3.2 static note — verify in Linux container] {err}", "linux_bash_version_note")
        return (err, "error")
    return (None, shell_label)


def infer_target(requested: str, package_kind: str, all_paths: list[str], entries: list[dict] | None = None) -> str:
    if requested != "auto":
        return requested
    if package_kind == "single_html":
        return "web_static"
    if package_kind == "exe_installer":
        return "windows"
    if package_kind in ("dmg", "mac_installer"):
        return "macos"
    if package_kind == "linux_installer":
        return "linux"
    # Ignore __MACOSX and third-party vendor dirs (e.g. _internal/ or pip/_vendor/distlib/*.exe) when inferring target OS
    lows = [
        p.lower() for p in all_paths
        if not p.startswith("__MACOSX/") and not path_in_vendor_dir(p)
    ]
    # Scripts (.bat/.cmd/.command/.sh) only count at shallow depth (<= 2 slashes) so stray deep scripts never flip platform!
    shallow_lows = [p for p in lows if p.rstrip("/").count("/") <= 2]
    has_win = (
        any(p.endswith((".exe", ".dll", ".msi")) for p in lows)
        or any(p.endswith((".bat", ".cmd")) for p in shallow_lows)
    )
    has_mac = (
        any(
            p.endswith((".app", ".app/", ".dylib", ".pkg", ".pkg/", ".mpkg", ".mpkg/"))
            or ".app/" in p or ".pkg/" in p or ".mpkg/" in p
            for p in lows
        )
        or any(p.endswith(".command") for p in shallow_lows)
    )
    has_lin = (
        any(p.endswith((".appimage", ".deb", ".rpm")) or bool(re.search(r"\.so(?:\.\d+)*$", p)) for p in lows)
        or any(p.endswith(".sh") for p in shallow_lows)
    )
    signals = [k for k, v in (("windows", has_win), ("macos", has_mac), ("linux", has_lin)) if v]
    if len(signals) > 1:
        if set(signals) == {"macos", "linux"} and any(
            p.endswith((".command", ".app", ".app/", ".dylib", ".pkg", ".pkg/", ".mpkg", ".mpkg/"))
            or ".app/" in p or ".pkg/" in p or ".mpkg/" in p
            for p in lows
        ):
            return "macos"
        return "multi"
    if len(signals) == 1:
        return signals[0]

    # Fallback for bare PyInstaller 6+ CLI onedir (e.g. MyApp + _internal/ without .app/.sh): check _internal/ native libs & binary magic
    internal_lows = [p.lower() for p in all_paths if "/_internal/" in f"/{p.lower()}" and not p.startswith("__MACOSX/")]
    if internal_lows:
        if any(p.endswith(".dylib") or ".framework/" in p for p in internal_lows):
            return "macos"
        if any(bool(re.search(r"\.so(?:\.\d+)*$", p)) for p in internal_lows):
            return "linux"
    if entries:
        for e in entries:
            if e["is_dir"] or e["is_symlink"] or not e["is_regular"]:
                continue
            p = e["path"].rstrip("/")
            if p.startswith("__MACOSX/") or p.count("/") > 1:
                continue
            base = p.split("/")[-1]
            if "." in base:
                continue
            has_x = bool(e["mode"] and (e["mode"] & 0o111) and (package_kind != "zip" or e["create_system"] == 3))
            if not has_x:
                continue
            try:
                head4 = e["read_fn"]()[:4]
            except Exception:
                head4 = b""
            if head4 == b"\x7fELF":
                return "linux"
            if head4 in (b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xca\xfe\xba\xbe", b"\xce\xfa\xed\xfe"):
                return "macos"

    if any(p.endswith((".html", ".htm")) for p in lows):
        return "web_static"
    return "multi"


def main() -> int:
    parser = argparse.ArgumentParser(description="grandma-qa static package inspector (v1.0.0)")
    parser.add_argument("package", help="Path to package file or directory")
    parser.add_argument("--target", default="auto", choices=["auto", "windows", "linux", "macos", "multi", "web_static"])
    parser.add_argument("--entry", default="", help="Optional explicit relative entry path")
    parser.add_argument("--json-out", default="", help="Write JSON report to this path")
    parser.add_argument("--evidence-dir", default="", help="Optional directory to dump evidence_files/ for Stage C")
    parser.add_argument("--sha256-only", action="store_true", help="Print only deterministic SHA256 digest and exit")
    args = parser.parse_args()

    pkg_path = pathlib.Path(args.package).expanduser().resolve()
    if not pkg_path.exists():
        print(json.dumps({"error": f"Path not found: {pkg_path}"}, ensure_ascii=False))
        return 2

    sha256 = compute_sha256(pkg_path)
    if args.sha256_only:
        print(sha256)
        return 0

    issues: list[dict] = []

    def add_issue(severity: str, code: str, message: str, detail: str = "", path: str = "") -> None:
        item = {"severity": severity, "code": code, "message": message}
        if detail:
            item["detail"] = detail
        if path:
            item["path"] = path
        issues.append(item)

    pkg_kind = detect_package_kind(pkg_path)
    size_b = total_size_bytes(pkg_path)

    # Normalized entries: {path, raw_path, is_dir, is_symlink, is_regular, mode, create_system, flag_bits, size, read_fn}
    entries: list[dict] = []
    temp_mount: str | None = None
    zip_obj: zipfile.ZipFile | None = None
    tar_obj: tarfile.TarFile | None = None
    static_limited = False

    try:
        if pkg_kind == "unsupported_archive":
            static_limited = True
            add_issue(
                "P1",
                "UNSUPPORTED_ARCHIVE_FORMAT",
                "Non-standard archive format (.7z/.rar); non-technical users on Windows/macOS cannot open it with built-in tools",
                "Repackage as standard .zip (Windows/macOS) or .tar.gz (Linux).",
                pkg_path.name,
            )
        elif pkg_kind in ("exe_installer", "mac_installer", "linux_installer"):
            static_limited = True
            info_map = {
                "exe_installer": (
                    "EXE_INSTALLER_STATIC_LIMIT",
                    "Standalone .exe/.msi binary cannot be unpacked by pure-stdlib static inspection; metadata checked only",
                    "Run Tier 2 Windows cloud QA (portable_exe for bare .exe, or silent install for .msi / --silent-args).",
                ),
                "mac_installer": (
                    "MAC_INSTALLER_STATIC_LIMIT",
                    "Standalone .pkg/.mpkg installer cannot be statically unpacked; metadata checked only",
                    "Run Stage B on macOS to check signature/notarization via spctl --type install and pkgutil.",
                ),
                "linux_installer": (
                    "LINUX_INSTALLER_STATIC_LIMIT",
                    "Standalone .AppImage/.deb/.rpm installer cannot be statically unpacked; metadata checked only",
                    "Verify installation/FUSE behavior on target Linux desktop.",
                ),
            }
            code_i, msg_i, det_i = info_map[pkg_kind]
            add_issue("INFO", code_i, msg_i, det_i, pkg_path.name)
            entries.append({
                "path": pkg_path.name,
                "raw_path": pkg_path.name,
                "is_dir": pkg_path.is_dir(),
                "is_symlink": pkg_path.is_symlink(),
                "is_regular": pkg_path.is_file() and not pkg_path.is_symlink(),
                "mode": None,
                "create_system": None,
                "flag_bits": 0,
                "size": size_b,
                "read_fn": lambda: b"",
            })
        elif pkg_kind == "single_html":
            entries.append({
                "path": pkg_path.name,
                "raw_path": pkg_path.name,
                "is_dir": False,
                "is_symlink": pkg_path.is_symlink(),
                "is_regular": pkg_path.is_file() and not pkg_path.is_symlink(),
                "mode": None,
                "create_system": None,
                "flag_bits": 0,
                "size": size_b,
                "read_fn": lambda p=pkg_path: safe_read_regular_file(p),
            })
        elif pkg_kind == "zip":
            try:
                zip_obj = zipfile.ZipFile(pkg_path, "r")
                try:
                    bad = zip_obj.testzip()
                    if bad is not None:
                        add_issue("P0", "ZIP_CRC_FAILED", f"ZIP CRC integrity check failed on entry: {bad}", path=bad)
                except RuntimeError as e:
                    static_limited = True
                    msg = str(e)
                    if "encrypted" in msg.lower():
                        add_issue("P0", "ZIP_ENCRYPTED", "ZIP archive is password-encrypted; non-technical users cannot double-click extract and static QA cannot inspect it", msg, pkg_path.name)
                    else:
                        add_issue("P0", "ZIP_TEST_RUNTIME_ERROR", f"ZIP integrity test failed: {msg}", path=pkg_path.name)
                except NotImplementedError as e:
                    static_limited = True
                    add_issue("P0", "ZIP_UNSUPPORTED_METHOD", f"ZIP uses non-standard compression (e.g. Deflate64/LZMA) unsupported by built-in OS extractors: {e}", path=pkg_path.name)
                except (zlib.error, lzma.LZMAError, Exception) as e:
                    static_limited = True
                    add_issue("P0", "ZIP_CORRUPT_DATA", f"Corrupt compressed data stream in ZIP: {type(e).__name__}: {e}", path=pkg_path.name)

                for info in zip_obj.infolist():
                    mode = (info.external_attr >> 16) & 0o177777
                    is_sym = (mode & 0o170000) == 0o120000
                    # Attempt UTF-8/GBK display fallback if 0x0800 flag missing (still flags missing 0x0800!)
                    disp_name = info.filename
                    if not (info.flag_bits & 0x0800) and not disp_name.isascii():
                        try:
                            raw_bytes = disp_name.encode("cp437")
                            for enc in ("utf-8", "gb18030"):
                                try:
                                    disp_name = raw_bytes.decode(enc)
                                    break
                                except UnicodeDecodeError:
                                    continue
                        except UnicodeEncodeError:
                            pass
                    def _read_zip(z=zip_obj, i=info) -> bytes:
                        try:
                            with z.open(i, "r") as zf_in:
                                return zf_in.read(MAX_READ_BYTES)
                        except (RuntimeError, NotImplementedError, zipfile.BadZipFile, zlib.error, lzma.LZMAError, OSError):
                            return b""
                    link_target = ""
                    if is_sym:
                        link_target = _read_zip()[:4096].decode("utf-8", errors="replace").strip()
                    entries.append({
                        "path": disp_name,
                        "raw_path": info.filename,
                        "is_dir": info.is_dir(),
                        "is_symlink": is_sym,
                        "is_hardlink": False,
                        "linkname": link_target,
                        "is_regular": (not info.is_dir()) and (not is_sym),
                        "mode": mode,
                        "create_system": info.create_system,
                        "flag_bits": info.flag_bits,
                        "size": info.file_size,
                        "read_fn": _read_zip,
                    })
            except (zipfile.BadZipFile, zlib.error, lzma.LZMAError, OSError) as e:
                static_limited = True
                add_issue("P0", "BAD_ZIP", f"Invalid or corrupt ZIP archive: {e}", path=pkg_path.name)
        elif pkg_kind == "tar_gz":
            try:
                tar_obj = tarfile.open(pkg_path, "r:*")
                for m in tar_obj.getmembers():
                    raw_name = m.name
                    clean_name = strip_dot_slash_prefix(raw_name)
                    if not clean_name or clean_name == ".":
                        continue
                    def _read_tar(t=tar_obj, mem=m) -> bytes:
                        if not mem.isreg():
                            return b""
                        try:
                            f = t.extractfile(mem)
                            return f.read(MAX_READ_BYTES) if f else b""
                        except (tarfile.TarError, zlib.error, lzma.LZMAError, EOFError, OSError):
                            return b""
                    entries.append({
                        "path": clean_name + ("/" if m.isdir() and not clean_name.endswith("/") else ""),
                        "raw_path": raw_name,
                        "is_dir": m.isdir(),
                        "is_symlink": m.issym() or m.islnk(),
                        "is_hardlink": m.islnk(),
                        "linkname": m.linkname if (m.issym() or m.islnk()) else "",
                        "is_regular": m.isreg(),
                        "mode": m.mode,
                        "create_system": 3,
                        "flag_bits": 0x0800,
                        "size": m.size,
                        "read_fn": _read_tar,
                    })
            except (tarfile.TarError, zlib.error, lzma.LZMAError, EOFError, OSError) as e:
                static_limited = True
                add_issue("P0", "BAD_TAR", f"Invalid or corrupt TAR archive: {e}", path=pkg_path.name)
        elif pkg_kind == "dmg":
            if sys.platform == "darwin" and shutil.which("hdiutil"):
                temp_mount = tempfile.mkdtemp(prefix="grandma-dmg-")
                try:
                    proc = subprocess.run(
                        ["hdiutil", "attach", "-nobrowse", "-readonly", "-noverify", "-mountpoint", temp_mount, str(pkg_path)],
                        input=b"Y\n",
                        stdout=subprocess.PIPE,
                        stderr=subprocess.PIPE,
                        timeout=30,
                    )
                    if proc.returncode != 0:
                        static_limited = True
                        add_issue("P0", "DMG_MOUNT_FAILED", "Failed to mount .dmg image read-only", proc.stderr.decode("utf-8", errors="replace").strip())
                    else:
                        root_m = pathlib.Path(temp_mount)
                        for dp, dns, fns in os.walk(root_m, followlinks=False):
                            dns[:] = sorted(d for d in dns if d != ".Trashes")
                            for d in dns:
                                dp_child = pathlib.Path(dp) / d
                                rel_d = dp_child.relative_to(root_m).as_posix() + "/"
                                st_d = dp_child.lstat()
                                is_sym_d = stat.S_ISLNK(st_d.st_mode)
                                entries.append({
                                    "path": rel_d,
                                    "raw_path": rel_d,
                                    "is_dir": not is_sym_d,
                                    "is_symlink": is_sym_d,
                                    "is_hardlink": False,
                                    "is_regular": False,
                                    "mode": st_d.st_mode,
                                    "create_system": 3,
                                    "flag_bits": 0x0800,
                                    "size": 0,
                                    "read_fn": lambda: b"",
                                })
                            for fn in sorted(fns):
                                p = pathlib.Path(dp) / fn
                                rel = p.relative_to(root_m).as_posix()
                                st = p.lstat()
                                is_sym = stat.S_ISLNK(st.st_mode)
                                is_reg = stat.S_ISREG(st.st_mode)
                                entries.append({
                                    "path": rel,
                                    "raw_path": rel,
                                    "is_dir": False,
                                    "is_symlink": is_sym,
                                    "is_regular": is_reg,
                                    "mode": st.st_mode,
                                    "create_system": 3,
                                    "flag_bits": 0x0800,
                                    "size": st.st_size if is_reg else 0,
                                    "read_fn": (lambda pp=p: safe_read_regular_file(pp)) if is_reg else (lambda: b""),
                                })
                except subprocess.TimeoutExpired:
                    static_limited = True
                    add_issue("P1", "DMG_MOUNT_TIMEOUT", ".dmg mount timed out (may contain interactive SLA dialog or corrupt image)", path=pkg_path.name)
            else:
                static_limited = True
                add_issue("INFO", "DMG_NON_MACOS", "Non-macOS host cannot mount .dmg images for inner inspection")
        elif pkg_kind == "directory":
            for dp, dns, fns in os.walk(pkg_path, followlinks=False):
                real_dns = []
                for d in sorted(dns):
                    dp_child = pathlib.Path(dp) / d
                    rel_d = dp_child.relative_to(pkg_path).as_posix() + "/"
                    st_d = dp_child.lstat()
                    is_sym = stat.S_ISLNK(st_d.st_mode)
                    entries.append({
                        "path": rel_d,
                        "raw_path": rel_d,
                        "is_dir": not is_sym,
                        "is_symlink": is_sym,
                        "is_regular": False,
                        "mode": st_d.st_mode,
                        "create_system": 3,
                        "flag_bits": 0x0800,
                        "size": 0,
                        "read_fn": lambda: b"",
                    })
                    if not is_sym:
                        real_dns.append(d)
                dns[:] = real_dns
                for fn in sorted(fns):
                    p = pathlib.Path(dp) / fn
                    rel = p.relative_to(pkg_path).as_posix()
                    st = p.lstat()
                    is_sym = stat.S_ISLNK(st.st_mode)
                    is_reg = stat.S_ISREG(st.st_mode)
                    entries.append({
                        "path": rel,
                        "raw_path": rel,
                        "is_dir": False,
                        "is_symlink": is_sym,
                        "is_regular": is_reg,
                        "mode": st.st_mode,
                        "create_system": 3,
                        "flag_bits": 0x0800,
                        "size": st.st_size if is_reg else 0,
                        "read_fn": (lambda pp=p: safe_read_regular_file(pp)) if is_reg else (lambda: b""),
                    })
        else:
            static_limited = True
            add_issue("INFO", "UNKNOWN_FILE_TYPE", f"Unrecognized delivery file type: {pkg_path.name}")

        all_paths = [e["path"] for e in entries]
        target = infer_target(args.target, pkg_kind, all_paths, entries)

        # ---- Structure analysis (ignore __MACOSX & hidden dot junk when finding logical single_root) ----
        non_junk_paths = [
            p for p in all_paths
            if p and p.split("/")[0] not in ("__MACOSX", ".DS_Store", "") and not p.split("/")[0].startswith("._")
        ]
        top_roots = sorted({p.split("/")[0] for p in non_junk_paths if p.split("/")[0]})
        single_root = None
        if pkg_kind in ("zip", "tar_gz"):
            if not entries:
                add_issue("P0", "EMPTY_ARCHIVE", "Archive is empty")
            else:
                has_loose_root_file = any("/" not in p.rstrip("/") and not p.endswith("/") for p in non_junk_paths)
                if len(top_roots) != 1 or has_loose_root_file:
                    add_issue(
                        "P1",
                        "NO_SINGLE_TOP_DIR",
                        f"Archive does not wrap contents in a single top-level directory (top items: {top_roots[:6]}); extracting will scatter files across Desktop",
                        "Wrap everything inside one short ASCII directory such as MyApp_v1.0/.",
                    )
                else:
                    single_root = top_roots[0]
                    if not single_root.isascii() or single_root in (".", ".."):
                        add_issue("P1", "NON_ASCII_TOP_DIR", f"Top-level directory name is non-ASCII: {single_root}", "Cross-locale extraction or script path resolution may garble non-ASCII root folder names.")

        # Collect visible items inside logical top directory (track whether each item is a dir like *.app)
        root_visible_items: list[str] = []
        root_dir_items: set[str] = set()
        for e in entries:
            p_raw = e["path"]
            p = p_raw.rstrip("/")
            if not p:
                continue
            parts = p.split("/")
            if parts[0] == "__MACOSX":
                continue
            if single_root:
                if len(parts) >= 2 and parts[0] == single_root:
                    item = parts[1]
                    if not item.startswith("."):
                        if item not in root_visible_items:
                            root_visible_items.append(item)
                        if len(parts) > 2 or e["is_dir"]:
                            root_dir_items.add(item)
            else:
                item = parts[0]
                if not item.startswith("."):
                    if item not in root_visible_items:
                        root_visible_items.append(item)
                    if len(parts) > 1 or e["is_dir"]:
                        root_dir_items.add(item)

        if pkg_kind not in ("single_html", "exe_installer", "mac_installer", "linux_installer") and len(root_visible_items) > 5:
            add_issue(
                "P1",
                "ROOT_TOO_CLUTTERED",
                f"Package root exposes {len(root_visible_items)} visible items; non-technical users may not know what to click",
                f"Root items: {root_visible_items[:12]}. Move internal code/deps into a subfolder and keep only a README + 1 launch entry.",
            )

        # ---- Detect entry candidates (files + *.app bundles + direct .app root + web_static HTML) & guides ----
        entry_candidates: list[str] = []
        guide_files: list[str] = []
        seen_entries: set[str] = set()
        is_direct_app_bundle = False

        # Case 1: Archive top-level single root IS itself a macOS *.app bundle (e.g. Finder "Compress MyApp.app")
        if single_root and single_root.lower().endswith(".app"):
            is_direct_app_bundle = True
            rel = f"{single_root}/"
            seen_entries.add(rel)
            entry_candidates.append(rel)
        # Case 2: User passed a MyApp.app bundle directly as directory
        elif pkg_kind == "directory" and pkg_path.name.lower().endswith(".app"):
            is_direct_app_bundle = True
            rel = f"{pkg_path.name}/"
            seen_entries.add(rel)
            entry_candidates.append(rel)

        # Case 3: *.app directories at logical root
        for item in root_visible_items:
            if item in root_dir_items and is_entry_candidate(item, is_dir=True, target=target):
                rel = f"{single_root}/{item}/" if single_root else f"{item}/"
                if rel not in seen_entries:
                    seen_entries.add(rel)
                    entry_candidates.append(rel)

        for e in entries:
            if e["is_dir"]:
                continue
            p = e["path"]
            parts = p.split("/")
            if parts[0] == "__MACOSX":
                continue
            depth = len(parts) - (1 if single_root else 0)
            name = parts[-1]
            has_x = bool(e["mode"] and (e["mode"] & 0o111) and (pkg_kind != "zip" or e["create_system"] == 3))
            if depth == 1:
                if is_guide_filename(name):
                    guide_files.append(p)
                if is_entry_candidate(name, is_dir=False, target=target, has_exec_bit=has_x) and p not in seen_entries:
                    seen_entries.add(p)
                    entry_candidates.append(p)

        entry_candidates.sort(key=lambda rel: entry_priority_key(rel.rstrip("/").split("/")[-1]))
        selected_entry = args.entry or (entry_candidates[0] if entry_candidates else "")
        if pkg_kind in ("single_html", "exe_installer", "mac_installer", "linux_installer") and not selected_entry:
            selected_entry = pkg_path.name
        if pkg_kind not in ("single_html", "exe_installer", "mac_installer", "linux_installer", "unsupported_archive") and not entry_candidates:
            add_issue("P0", "NO_CLEAR_ENTRY", "No clear double-clickable entry point found in package root (.bat/.command/.sh/.exe/.msi/.app/.pkg or index.html)")
        elif len(entry_candidates) > 2:
            add_issue(
                "P1",
                "MULTIPLE_ENTRIES",
                f"Package root contains {len(entry_candidates)} launchable entries; non-technical users may click the wrong one",
                f"Candidates: {entry_candidates}",
            )

        # ---- Per-file checks ----
        has_python_exe = any(p.lower().endswith("/python.exe") or p.lower() == "python.exe" for p in all_paths)
        has_vcruntime = any(p.lower().endswith("/vcruntime140.dll") or p.lower() == "vcruntime140.dll" for p in all_paths)
        has_win_native_ext = any(p.lower().endswith((".pyd", ".dll")) for p in all_paths)
        has_dotnet_runtimeconfig = [p for p in all_paths if p.lower().endswith(".runtimeconfig.json")]
        has_coreclr = any(p.lower().endswith("coreclr.dll") for p in all_paths)
        has_jar = [p for p in all_paths if p.lower().endswith(".jar")]
        has_java_exe = any(p.lower().endswith("/java.exe") or p.lower() == "java.exe" for p in all_paths)
        has_bundled_unix_python = any(
            re.search(r"(?:^|/)(?:bin/)?python3?(?:\.\d+)?$", p.lower()) and not p.lower().endswith(".py")
            for p in all_paths
        )
        has_bundled_unix_git = any(re.search(r"(?:^|/)bin/git$", p.lower()) for p in all_paths)
        intranet_web_signals = False
        guide_combined_text = ""

        mac_junk = []
        git_leaks = []
        win_utf8_missing = []
        win_illegal_chars = []
        win_reserved_names = []
        win_trailing_space_dot = []
        win_symlinks = []
        win_long_paths = []
        win_foreign_libs = []
        linux_foreign_bins = []
        macos_foreign_bins = []
        bundled_db_files = []

        for e in entries:
            p = e["path"]
            raw_p = e["raw_path"]
            parts = p.rstrip("/").split("/")
            raw_parts = raw_p.rstrip("/").split("/")
            base = parts[-1] if parts else ""
            base_low = base.lower()
            low = p.lower()

            # Unsafe archive paths (normalize relative symlinks against member parent dir; allow valid in-archive `../`)
            if pkg_kind in ("zip", "tar_gz"):
                if raw_p.startswith(("/", "\\")) or "\\" in raw_p or ".." in raw_parts or re.match(r"^[A-Za-z]:[/\\]", raw_p):
                    add_issue("P0", "UNSAFE_ARCHIVE_PATH", f"Unsafe archive path (absolute path, drive letter, backslash, or '..' traversal): {raw_p}", path=raw_p)
                link_t = e.get("linkname", "")
                if link_t and link_escapes_archive(p, link_t, bool(e.get("is_hardlink", False))):
                    add_issue("P0", "UNSAFE_ARCHIVE_SYMLINK", f"Archive symlink/hardlink escapes package root: {raw_p} -> {link_t}", path=raw_p)

            # macOS junk & .git
            if parts and (parts[0] == "__MACOSX" or base == ".DS_Store" or base.startswith("._")):
                mac_junk.append(p)
            if ".git" in parts:
                git_leaks.append(p)

            # Windows archive & directory metadata rules (UTF-8 flag is ZIP-only; illegal chars/reserved names/trailing space-dot/symlinks/long paths apply to directories too!)
            if target in ("windows", "multi") and pkg_kind in ("zip", "directory"):
                if pkg_kind == "zip" and not raw_p.isascii() and not (e["flag_bits"] & 0x0800):
                    win_utf8_missing.append(p)
                if any(c in ILLEGAL_WIN_CHARS for c in p):
                    win_illegal_chars.append(p)
                for seg in parts:
                    if not seg or seg in {".", "..", "__MACOSX"}:
                        continue
                    stem = seg.split(".", 1)[0].upper()
                    if stem in WIN_RESERVED_DEVICE_NAMES:
                        win_reserved_names.append(p)
                        break
                for seg in parts:
                    if not seg or seg in {".", "..", "__MACOSX"}:
                        continue
                    if seg.endswith((" ", ".")):
                        win_trailing_space_dot.append(p)
                        break
                if e["is_symlink"]:
                    win_symlinks.append(p)
                if len(p) >= 180:
                    win_long_paths.append(p)

            if e["is_dir"]:
                continue

            # Skip symlinks and non-regular files for content reading (prevents FIFO hang / OOM / host file exfiltration!)
            if e["is_symlink"] or not e["is_regular"]:
                continue

            # Foreign native libs check (for Linux/macOS skip vendor dirs like pip/_vendor/distlib/*.exe stubs!)
            in_vendor_now = path_in_vendor_dir(p)
            if target == "windows" and low.endswith((".so", ".dylib")):
                win_foreign_libs.append(p)
            if target == "linux" and not in_vendor_now and low.endswith((".exe", ".dll", ".dylib")):
                linux_foreign_bins.append(p)
            if target == "macos" and not in_vendor_now and low.endswith((".exe", ".dll")):
                macos_foreign_bins.append(p)

            # Track non-empty bundled SQLite/DB files (outside vendor dirs) to warn before shipping or cloud upload
            if not in_vendor_now and low.endswith((".db", ".sqlite", ".sqlite3")) and e["size"] > 0:
                bundled_db_files.append(p)

            # Real .env leak & sensitive key filename check
            in_vendor = path_in_vendor_dir(p)
            in_vendor_test = in_vendor and any(seg.lower() in ("test", "tests", "testing", "fixtures") for seg in parts[:-1])
            if base == ".env" or (base.startswith(".env.") and base_low not in ENV_WHITELIST_NAMES):
                add_issue("P0", "REAL_ENV_LEAK", f"Real environment file leaked into package (may contain secrets or local paths): {p}", path=p)
            ext = pathlib.PurePosixPath(p).suffix.lower()
            if base_low in SENSITIVE_KEY_FILENAMES or ext in {".key", ".p12", ".pfx", ".jks"}:
                if in_vendor_test:
                    add_issue("INFO", "VENDOR_TEST_KEY_FILE", f"Test fixture key file inside third-party test dir (downgraded to INFO): {p}", path=p)
                else:
                    add_issue("P0", "SENSITIVE_KEY_FILE", f"Potential private key or credential file bundled in package: {p}", path=p)

            # Read first 1MB even for >1MB files (read_fn caps at MAX_READ_BYTES safely; catches secrets in >1MB JS bundles)
            try:
                raw = e["read_fn"]()
            except Exception:
                continue
            if not raw or is_binary_bytes(raw):
                continue

            text_s = raw.decode("utf-8", errors="replace")

            # Content-aware .pem check: allow public CA cert bundles (e.g. PyInstaller _internal/certifi/cacert.pem)
            if ext == ".pem":
                head_pem = text_s[:8192]
                has_priv = "PRIVATE KEY" in head_pem
                is_pub_cert = ("BEGIN CERTIFICATE" in head_pem) and not has_priv
                if has_priv or (not is_pub_cert and any(k in base_low for k in ("key", "priv", "secret"))):
                    if in_vendor_test:
                        add_issue("INFO", "VENDOR_TEST_KEY_FILE", f"Test fixture .pem file inside third-party test dir: {p}", path=p)
                    else:
                        add_issue("P0", "SENSITIVE_KEY_FILE", f"Potential private key .pem file bundled in package: {p}", path=p)

            # Universal secret scan (never echoes raw secret values!)
            for s_name, s_pat in SECRET_PATTERNS:
                if s_name in {"OPENAI_OR_API_KEY", "DB_CONN_STRING", "JWT_TOKEN", "NPMRC_AUTH_TOKEN"} and base_low in ENV_WHITELIST_NAMES:
                    continue
                if s_name == "OPENAI_OR_API_KEY" and ext in {".css", ".scss", ".less"}:
                    continue
                matched = False
                for m_sec in s_pat.finditer(text_s):
                    val = m_sec.group(0)
                    if s_name == "AWS_ACCESS_KEY" and val in AWS_EXAMPLE_KEYS:
                        continue
                    if s_name == "OPENAI_OR_API_KEY":
                        v_low = val.lower()
                        if any(h in v_low for h in OPENAI_PLACEHOLDER_HINTS) or not any(ch.isdigit() for ch in val):
                            continue
                    elif s_name == "DB_CONN_STRING":
                        pwd = m_sec.group(1).lower()
                        if any(h in pwd for h in CRED_PLACEHOLDER_HINTS):
                            continue
                    elif s_name == "JWT_TOKEN":
                        sig = val.rsplit(".", 1)[-1]
                        if sig in JWT_EXAMPLE_SIGS:
                            continue
                    elif s_name == "NPMRC_AUTH_TOKEN":
                        tok = m_sec.group(1).lower()
                        if any(h in tok for h in CRED_PLACEHOLDER_HINTS):
                            continue
                    matched = True
                    break
                if matched:
                    if in_vendor_test and s_name in {"PRIVATE_KEY_PEM", "JWT_TOKEN"}:
                        add_issue("INFO", f"VENDOR_TEST_{s_name}", f"Test fixture credential inside third-party test dir ({s_name}): {p}", path=p)
                    else:
                        add_issue("P0", f"SECRET_LEAK_{s_name}", f"Potential plaintext secret/private key detected ({s_name}): {p}", path=p)

            need_guide_check = p in guide_files

            # Guide format check (pure ASCII .txt does NOT require UTF-8 BOM; only non-ASCII .txt requires BOM + CRLF)
            if need_guide_check:
                text_g = raw.decode("utf-8-sig", errors="replace")
                guide_combined_text += "\n" + text_g
                if target in ("windows", "multi") and low.endswith(".txt"):
                    missing_bom = (not raw.isascii()) and (not raw.startswith(b"\xef\xbb\xbf"))
                    has_bare_lf = b"\n" in raw.replace(b"\r\n", b"")
                    if missing_bom or has_bare_lf:
                        add_issue(
                            "P1",
                            "GUIDE_ENCODING_NOT_WIN_NOTEPAD",
                            f"Windows .txt guide should use CRLF line endings (and UTF-8 BOM if non-ASCII) for legacy Windows Notepad compatibility: {p}",
                            path=p,
                        )

            if in_vendor:
                if base_low == "pyvenv.cfg" or (len(parts) >= 2 and parts[-2] == "bin"):
                    head_line = text_s[:4096] if base_low == "pyvenv.cfg" else text_s.splitlines()[0] if text_s else ""
                    for dp_pat in DEV_PATH_PATTERNS:
                        m = dp_pat.search(head_line)
                        if m:
                            add_issue("P0", "HARDCODED_DEV_PATH", f"Hardcoded developer machine path leaked in virtualenv/script ({m.group(0)}): {p}", path=p)
                            break
                continue

            # Windows .bat/.cmd strict format
            if target in ("windows", "multi") and low.endswith((".bat", ".cmd")):
                if raw.startswith(b"\xef\xbb\xbf"):
                    add_issue("P0", "BAT_HAS_BOM", f".bat/.cmd script contains UTF-8 BOM; Windows cmd.exe will fail on line 1: {p}", path=p)
                if not raw.isascii():
                    add_issue("P0", "BAT_NON_ASCII", f".bat/.cmd script contains non-ASCII characters; may garble or break across Windows locales: {p}", path=p)
                if b"\n" in raw.replace(b"\r\n", b""):
                    add_issue("P0", "BAT_NOT_CRLF", f".bat/.cmd script does not use strict CRLF line endings; Windows cmd labels/lines may break: {p}", path=p)

            # Linux/macOS .sh/.command checks
            if target in ("linux", "macos", "multi") and low.endswith((".sh", ".command")):
                if b"\r\n" in raw:
                    add_issue("P0", "SH_HAS_CRLF", f"Shell script contains Windows CRLF line endings (^M bad interpreter on Linux/macOS): {p}", path=p)
                syn_err, syn_kind = shell_syntax_check(raw, target, is_command_script=low.endswith(".command"))
                if syn_err:
                    sev = "INFO" if syn_kind == "linux_bash_version_note" else "P0"
                    add_issue(sev, "SH_SYNTAX_ERROR", f"Shell syntax check reported an issue: {p}", syn_err, path=p)
                has_shebang = raw.startswith(b"#!")
                is_root_script = p in entry_candidates or (len(parts) - (1 if single_root else 0) == 1)
                if e["mode"] is not None and (is_root_script or has_shebang):
                    if pkg_kind == "zip":
                        if e["create_system"] != 3 or not (e["mode"] & 0o111):
                            add_issue("P0", "SH_NO_EXEC_BIT", f"ZIP metadata missing Unix executable bit (+x) on script; direct launch will fail with Permission denied: {p}", path=p)
                    elif not (e["mode"] & 0o111):
                        add_issue("P0", "SH_NO_EXEC_BIT", f"Script lacks executable permission bit (+x): {p}", path=p)

                if target in ("macos", "multi") and is_root_script:
                    clt_hits = []
                    lines_s = text_s.splitlines()
                    if lines_s:
                        m_sb = CLT_SHEBANG_PATTERN.match(lines_s[0].strip())
                        if m_sb:
                            sb_cmd = m_sb.group(1)
                            if not ((sb_cmd.startswith("python") and has_bundled_unix_python) or (sb_cmd == "git" and has_bundled_unix_git)):
                                clt_hits.append(sb_cmd)
                    for raw_ln in lines_s:
                        ln = raw_ln.strip()
                        if not ln or ln.startswith("#") or ln.startswith(("echo ", "printf ", "command -v ", "which ")):
                            continue
                        m_clt = CLT_SHIM_CMD_PATTERN.search(ln)
                        if m_clt:
                            cmd_nm = m_clt.group(1)
                            if cmd_nm.startswith(("python", "pip")) and has_bundled_unix_python:
                                continue
                            if cmd_nm == "git" and has_bundled_unix_git:
                                continue
                            if cmd_nm not in clt_hits:
                                clt_hits.append(cmd_nm)
                    if clt_hits:
                        add_issue(
                            "P0",
                            "MAC_CLT_SHIM_DEPENDENCY",
                            f"macOS launch script invokes system {', '.join(clt_hits)} without bundling a runtime; fresh Macs without Xcode CLT will pop up an install prompt and block: {p}",
                            path=p,
                        )

                if target in ("linux", "multi") and low.endswith(".sh"):
                    if "sed -i ''" in text_s or 'sed -i ""' in text_s:
                        add_issue("P1", "LINUX_BSD_SED", f"Linux .sh uses macOS BSD syntax `sed -i ''` which fails under GNU sed: {p}", path=p)
                    if "/opt/homebrew" in text_s:
                        add_issue("P0", "LINUX_HOMEBREW_PATH", f"Script hardcodes macOS /opt/homebrew path: {p}", path=p)
                    if re.search(r"^\s*open\s+", text_s, flags=re.MULTILINE):
                        add_issue("P1", "LINUX_MACOS_OPEN_CMD", f"Linux .sh invokes macOS `open` command (use xdg-open or print URL fallback on Linux): {p}", path=p)

            # Dev path & LAN IP scan (skip docs; only on known text files)
            is_doc = ext in DOC_EXTENSIONS
            if not is_doc and (ext in TEXT_EXTENSIONS or base_low in {"dockerfile", "makefile"}):
                for dp_pat in DEV_PATH_PATTERNS:
                    m = dp_pat.search(text_s)
                    if m:
                        add_issue("P0", "HARDCODED_DEV_PATH", f"Hardcoded developer machine path detected ({m.group(0)}): {p}", path=p)
                        break
                lan_ip = find_hardcoded_lan_ip(text_s)
                if lan_ip:
                    add_issue("P1", "HARDCODED_LAN_IP", f"Potential hardcoded LAN host IP detected ({lan_ip}): {p}", path=p)
                if re.search(r"(?:uvicorn|flask|fastapi|http\.server|0\.0\.0\.0|listen\(|app\.run\(|streamlit|gradio)", text_s, re.IGNORECASE):
                    intranet_web_signals = True

        # Emit aggregated archive/platform issues
        if mac_junk:
            add_issue("P1", "MACOS_JUNK_FILES", f"macOS metadata junk bundled ({len(mac_junk)} files, e.g. {mac_junk[:3]})")
        if git_leaks:
            add_issue("P1", "GIT_DIR_LEAKED", f".git repository history leaked into package ({len(git_leaks)} entries)")
        if win_utf8_missing:
            add_issue("P0", "ZIP_MISSING_UTF8_FLAG", f"ZIP non-ASCII filenames lack UTF-8 0x0800 flag ({len(win_utf8_missing)} entries, e.g. {win_utf8_missing[:3]}); Windows Explorer may garble or fail extraction")
        if win_illegal_chars:
            add_issue("P0", "WIN_ILLEGAL_CHAR", f"Filename contains Windows-illegal characters (e.g. {win_illegal_chars[:3]})")
        if win_reserved_names:
            add_issue("P0", "WIN_RESERVED_DEVICE_NAME", f"Path uses Windows reserved DOS device name (CON/PRN/AUX/NUL/COM1-9/LPT1-9, e.g. {win_reserved_names[:3]}); extraction fails on Windows")
        if win_trailing_space_dot:
            add_issue("P0", "WIN_TRAILING_SPACE_OR_DOT", f"Path segment ends with space or dot (e.g. {win_trailing_space_dot[:3]}); Windows Explorer cannot extract or delete cleanly")
        if win_symlinks:
            add_issue("P0", "WIN_SYMLINK_IN_ZIP", f"Windows package contains symlinks (e.g. {win_symlinks[:3]}); extraction may fail for non-admin users")
        if win_long_paths:
            add_issue("P0", "WIN_PATH_TOO_LONG", f"Archive contains very long paths (>=180 chars, e.g. {win_long_paths[0]}); extracting to Desktop may exceed Windows 260-char MAX_PATH")
        if win_foreign_libs:
            add_issue("P0", "WIN_FOREIGN_NATIVE_LIB", f"Windows package contains non-Windows native libraries (.so/.dylib, {len(win_foreign_libs)} files, e.g. {win_foreign_libs[:3]})")
        if linux_foreign_bins:
            add_issue("P0", "LINUX_FOREIGN_BINARY", f"Linux package contains Windows/macOS binaries ({len(linux_foreign_bins)} files, e.g. {linux_foreign_bins[:3]})")
        if macos_foreign_bins:
            add_issue("P0", "MACOS_FOREIGN_BINARY", f"macOS package contains Windows binaries ({len(macos_foreign_bins)} files, e.g. {macos_foreign_bins[:3]})")
        if bundled_db_files:
            add_issue(
                "INFO",
                "BUNDLED_DATABASE_FILE",
                f"Package bundles non-empty database file(s) ({len(bundled_db_files)}, e.g. {bundled_db_files[:3]}); verify they are demo/empty databases and not real production data (especially before cloud QA upload)",
            )

        if target in ("windows", "multi"):
            if has_python_exe and not has_vcruntime:
                add_issue("P0", "WIN_MISSING_VCRUNTIME", "Portable Windows Python package is missing vcruntime140.dll; clean Windows machines will fail to launch")
            elif has_win_native_ext and not has_vcruntime:
                add_issue("INFO", "WIN_CHECK_VCRUNTIME", "Package includes native .dll/.pyd extensions without bundled vcruntime140.dll; verify on a clean Windows host without VC++ Redistributable")
            if has_dotnet_runtimeconfig and not has_coreclr:
                add_issue("INFO", "WIN_FRAMEWORK_DEPENDENT_DOTNET", f"Detected .NET runtimeconfig ({has_dotnet_runtimeconfig[0]}) without bundled coreclr.dll; may require .NET runtime installation")
            if has_jar and not has_java_exe:
                add_issue("INFO", "WIN_MISSING_JRE", f"Detected .jar ({has_jar[0]}) without bundled JRE; non-technical users rarely have Java installed")

        # Guide completeness checks (bilingual English + Chinese keywords, case-insensitive)
        is_standard_dmg_installer = (
            pkg_kind == "dmg"
            and len(entry_candidates) == 1
            and entry_candidates[0].rstrip("/").lower().endswith((".app", ".pkg", ".mpkg"))
        )
        if pkg_kind not in ("single_html", "exe_installer", "mac_installer", "linux_installer", "unsupported_archive") and not is_direct_app_bundle and not is_standard_dmg_installer:
            if not guide_files:
                add_issue("P1", "MISSING_USER_GUIDE", "No end-user quick-start guide found in package root (e.g. README.txt or 00_READ_ME_FIRST.txt)")
            else:
                g_low = guide_combined_text.lower()
                missing_topics = []
                if pkg_kind in ("zip", "tar_gz") and not any(k in g_low for k in ("解压", "extract", "unzip")):
                    missing_topics.append("extract all files before running")
                if target in ("windows", "macos", "multi") and not any(
                    k in g_low for k in (
                        "smartscreen", "more info", "run anyway", "gatekeeper", "open anyway",
                        "antivirus", "defender", "privacy & security", "security",
                        "更多信息", "拦截", "360", "安全性", "仍要打开", "信任",
                    )
                ):
                    missing_topics.append("OS SmartScreen/Gatekeeper/antivirus bypass steps")
                if not any(k in g_low for k in ("日志", "log", "报错", "出错", "error", "troubleshoot")):
                    missing_topics.append("which log file to share when reporting errors")
                if intranet_web_signals and not any(
                    k in g_low for k in (
                        "firewall", "lan", "local network", "single host", "one host", "one computer", "same network",
                        "防火墙", "主机", "一台", "局域网", "同一",
                    )
                ):
                    missing_topics.append("LAN single-host launch & firewall allow reminder")
                if missing_topics:
                    add_issue("P1", "GUIDE_MISSING_KEY_TOPICS", f"Quick-start guide is missing key non-technical hints: {'; '.join(missing_topics)}", path=guide_files[0])

        # Dump evidence files for Stage C blind Grandma subagent (ONLY regular non-symlink files!)
        evidence_files_written: list[str] = []
        if args.evidence_dir:
            ev_root = pathlib.Path(args.evidence_dir) / "evidence_files"
            ev_root.mkdir(parents=True, exist_ok=True)
            tree_lines = all_paths[:200]
            if len(all_paths) > 200:
                tree_lines.append(f"... ({len(all_paths) - 200} more files)")
            (ev_root / "file_tree.txt").write_text("\n".join(tree_lines) + "\n", encoding="utf-8")
            evidence_files_written.append(str(ev_root / "file_tree.txt"))

            entry_map = {e["path"]: e for e in entries if e["is_regular"] and not e["is_symlink"]}
            for idx, gp in enumerate(guide_files[:3]):
                if gp in entry_map:
                    try:
                        raw = entry_map[gp]["read_fn"]()[:32768]
                        if raw and not is_binary_bytes(raw):
                            out_p = ev_root / f"guide_{idx}_{pathlib.PurePosixPath(gp).name}.txt"
                            out_p.write_text(raw.decode("utf-8-sig", errors="replace"), encoding="utf-8")
                            evidence_files_written.append(str(out_p))
                    except Exception:
                        pass
            for idx, ep in enumerate(entry_candidates[:3]):
                if ep in entry_map and entry_map[ep]["size"] <= 65536:
                    try:
                        raw = entry_map[ep]["read_fn"]()
                        if raw and not is_binary_bytes(raw):
                            out_p = ev_root / f"entry_{idx}_{pathlib.PurePosixPath(ep).name}.txt"
                            out_p.write_text(raw.decode("utf-8", errors="replace"), encoding="utf-8")
                            evidence_files_written.append(str(out_p))
                    except Exception:
                        pass

        p0_count = sum(1 for i in issues if i["severity"] == "P0")
        p1_count = sum(1 for i in issues if i["severity"] == "P1")
        has_secret_risk = any(i["code"].startswith(("SECRET_LEAK_", "REAL_ENV_LEAK", "SENSITIVE_KEY_FILE")) for i in issues)

        report = {
            "input_path": str(pkg_path),
            "input_name": pkg_path.name,
            "input_sha256": sha256,
            "size_bytes": size_b,
            "size_mb": round(size_b / (1024 * 1024), 2),
            "file_count": len(entries),
            "package_kind": pkg_kind,
            "target_platform": target,
            "static_limited": static_limited,
            "top_level_roots": top_roots[:20],
            "root_visible_items": root_visible_items[:30],
            "entry_candidates": entry_candidates,
            "selected_entry": selected_entry,
            "guide_files": guide_files,
            "intranet_web_signals": intranet_web_signals,
            "has_secret_risk": has_secret_risk,
            "summary": {"p0": p0_count, "p1": p1_count, "info": sum(1 for i in issues if i["severity"] == "INFO")},
            "issues": issues,
            "evidence_files": evidence_files_written,
        }

        out_text = json.dumps(report, ensure_ascii=False, indent=2)
        if args.json_out:
            out_path = pathlib.Path(args.json_out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(out_text + "\n", encoding="utf-8")
        print(out_text)
        return 0
    finally:
        if zip_obj is not None:
            zip_obj.close()
        if tar_obj is not None:
            tar_obj.close()
        if temp_mount is not None:
            try:
                subprocess.run(["hdiutil", "detach", "-force", temp_mount], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            except subprocess.TimeoutExpired:
                pass
            shutil.rmtree(temp_mount, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
