#!/usr/bin/env python3
"""
Cross-platform smoke test suite for grandma-qa (v1.0.0).
Runs on Ubuntu, macOS, and Windows with Python 3.9+ standard library only.
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import stat
import subprocess
import sys
import tempfile
import zipfile

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
INSPECT_PY = REPO_ROOT / "scripts" / "inspect_package.py"
DEMO_BUILDER = REPO_ROOT / "examples" / "build_demo_pkg.py"


def run_inspect(pkg: pathlib.Path, extra_args: list[str] | None = None) -> dict:
    cmd = [sys.executable, str(INSPECT_PY), str(pkg)] + (extra_args or [])
    out = subprocess.check_output(cmd, text=True)
    return json.loads(out)


def add_zip_file(zf: zipfile.ZipFile, arc: str, data: bytes, mode: int = 0o644, is_sym: bool = False) -> None:
    zi = zipfile.ZipInfo(arc)
    zi.create_system = 3
    zi.compress_type = zipfile.ZIP_DEFLATED
    if not arc.isascii():
        zi.flag_bits |= 0x0800
    zi.external_attr = ((stat.S_IFLNK | 0o777) if is_sym else (stat.S_IFREG | mode)) << 16
    zf.writestr(zi, data)


def test_vendored_linux_inner_harness_identical() -> None:
    src = REPO_ROOT / "scripts" / "linux_inner_qa.sh"
    vendored = REPO_ROOT / "runner-template" / "scripts" / "linux_inner_qa.sh"
    assert src.is_file() and vendored.is_file(), "Missing linux_inner_qa.sh"
    h1 = hashlib.sha256(src.read_bytes()).hexdigest()
    h2 = hashlib.sha256(vendored.read_bytes()).hexdigest()
    assert h1 == h2, f"linux_inner_qa.sh drifted between scripts/ ({h1}) and runner-template/ ({h2})"
    print("PASS: vendored linux_inner_qa.sh hash matches single source of truth")


def test_demo_package_catches_expected_bugs() -> None:
    with tempfile.TemporaryDirectory() as td:
        demo_zip = pathlib.Path(td) / "demo_broken_win_app.zip"
        subprocess.check_call([sys.executable, str(DEMO_BUILDER), "--out", str(demo_zip)], stdout=subprocess.DEVNULL)
        sha_before = subprocess.check_output([sys.executable, str(INSPECT_PY), str(demo_zip), "--sha256-only"], text=True).strip()
        rep = run_inspect(demo_zip)
        sha_after = subprocess.check_output([sys.executable, str(INSPECT_PY), str(demo_zip), "--sha256-only"], text=True).strip()
        assert sha_before == sha_after == rep["input_sha256"], "SHA256 mismatch"
        codes = {i["code"] for i in rep["issues"]}
        for expected in (
            "BAT_HAS_BOM",
            "BAT_NON_ASCII",
            "BAT_NOT_CRLF",
            "WIN_MISSING_VCRUNTIME",
            "HARDCODED_DEV_PATH",
            "HARDCODED_LAN_IP",
            "REAL_ENV_LEAK",
            "BUNDLED_DATABASE_FILE",
            "MACOS_JUNK_FILES",
            "ROOT_TOO_CLUTTERED",
            "GUIDE_MISSING_KEY_TOPICS",
        ):
            assert expected in codes, f"Missing expected issue {expected}; got {sorted(codes)}"
        print("PASS: synthetic demo package caught all expected P0/P1/INFO issues with zero mutation")


def test_clean_english_windows_package_zero_false_positives() -> None:
    with tempfile.TemporaryDirectory() as td:
        z = pathlib.Path(td) / "CleanEnglishWin.zip"
        guide = (
            "Quick Start Guide\r\n"
            "1. Right-click and Extract All files before running.\r\n"
            "2. Double-click 01_START.bat (if SmartScreen appears, click More Info -> Run Anyway).\r\n"
            "3. Run on one host PC only and allow Private & Public Firewall access on the LAN.\r\n"
            "4. If any error occurs, send logs/app.log to support.\r\n"
        ).encode("ascii")
        with zipfile.ZipFile(z, "w") as zf:
            add_zip_file(zf, "CleanApp/01_START.bat", b"@echo off\r\necho Ready\r\n")
            add_zip_file(zf, "CleanApp/README.txt", guide)
            add_zip_file(zf, "CleanApp/app/server.py", b'import http.server\n# example 10.100.0.0/16\nPROBE = "192.168.255.255"\n')
            add_zip_file(zf, "CleanApp/_system/py/Lib/ipaddress.py", b'DOC = "10.0.0.0"\n')
            add_zip_file(zf, "CleanApp/_system/py/python.exe", b"MZ\x90\x00" + b"\x00" * 32)
            add_zip_file(zf, "CleanApp/_system/py/vcruntime140.dll", b"MZ\x90\x00" + b"\x00" * 32)
        rep = run_inspect(z)
        assert rep["target_platform"] == "windows", rep["target_platform"]
        assert rep["summary"]["p0"] == 0 and rep["summary"]["p1"] == 0, rep["issues"]
        print("PASS: clean English ASCII Windows package -> 0 P0, 0 P1 (no BOM/case/LAN-IP false positives)")


def test_secret_precision_and_no_raw_echo() -> None:
    with tempfile.TemporaryDirectory() as td:
        z_fp = pathlib.Path(td) / "secret_fp.zip"
        with zipfile.ZipFile(z_fp, "w") as zf:
            add_zip_file(zf, "App/01_start.sh", b"#!/bin/bash\necho ok\n", mode=0o755)
            add_zip_file(zf, "App/README.txt", b"Extract first. Send logs on error.\n")
            add_zip_file(zf, "App/ui.css", b".sk-toggleable__label-arrow { color: blue; }\n")
            add_zip_file(zf, "App/code.py", b'PEM = "-----BEGIN PRIVATE KEY-----"\nDOC = "AKIAIOSFODNN7EXAMPLE"\n')
            add_zip_file(zf, "App/.env.example", b"OPENAI_API_KEY=sk-your-openai-api-key-here\n")
        rep_fp = run_inspect(z_fp)
        assert rep_fp["summary"]["p0"] == 0, rep_fp["issues"]

        z_tp = pathlib.Path(td) / "secret_tp.zip"
        fake_secret = "sk-proj-9a8b7c6d5e4f3a2b1c0d9e8f"
        with zipfile.ZipFile(z_tp, "w") as zf:
            add_zip_file(zf, "App/01_start.sh", b"#!/bin/bash\necho ok\n", mode=0o755)
            add_zip_file(zf, "App/cfg.py", f'KEY = "{fake_secret}"\n'.encode("utf-8"))
        rep_tp = run_inspect(z_tp)
        assert any(i["code"] == "SECRET_LEAK_OPENAI_OR_API_KEY" for i in rep_tp["issues"]), rep_tp["issues"]
        assert fake_secret not in json.dumps(rep_tp), "Raw secret value must never be echoed in report!"
        print("PASS: secret scan avoids false positives and never echoes raw secret values")


def test_dev_paths_windows_macos_linux() -> None:
    with tempfile.TemporaryDirectory() as td:
        z = pathlib.Path(td) / "dev_paths.zip"
        with zipfile.ZipFile(z, "w") as zf:
            add_zip_file(zf, "App/01_START.bat", b"@echo off\r\necho ok\r\n")
            add_zip_file(zf, "App/win.json", '{"p":"C:\\\\Users\\\\Alice\\\\proj\\\\data"}\n'.encode("utf-8"))
            add_zip_file(zf, "App/lin.json", '{"p":"/home/bob/work/app"}\n'.encode("utf-8"))
            add_zip_file(zf, "App/ci.json", '{"p":"/home/runner/work/app"}\n'.encode("utf-8"))
        rep = run_inspect(z)
        dp_paths = {i.get("path") for i in rep["issues"] if i["code"] == "HARDCODED_DEV_PATH"}
        assert "App/win.json" in dp_paths and "App/lin.json" in dp_paths, dp_paths
        assert "App/ci.json" not in dp_paths, f"Should ignore /home/runner/: {dp_paths}"
        print("PASS: dev path detection catches Windows JSON & Linux /home/ while ignoring /home/runner/")


def test_pyinstaller6_bare_onedir_and_installers() -> None:
    with tempfile.TemporaryDirectory() as td:
        z_lin = pathlib.Path(td) / "py6_lin.zip"
        with zipfile.ZipFile(z_lin, "w") as zf:
            add_zip_file(zf, "MyCli/mycli", b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32, mode=0o755)
            add_zip_file(zf, "MyCli/_internal/libfoo.so.1", b"\x7fELF" + b"\x00" * 16)
            add_zip_file(zf, "MyCli/_internal/libfoo.so", b"libfoo.so.1", is_sym=True)
            add_zip_file(zf, "MyCli/README.txt", b"Extract first. Share logs on error.\n")
        rep_lin = run_inspect(z_lin)
        assert rep_lin["target_platform"] == "linux" and rep_lin["summary"]["p0"] == 0, rep_lin["issues"]

        pkg_f = pathlib.Path(td) / "App-1.0.pkg"
        pkg_f.write_bytes(b"xar!\x00\x1c" + b"\x00" * 32)
        rep_pkg = run_inspect(pkg_f)
        assert rep_pkg["package_kind"] == "mac_installer" and rep_pkg["summary"]["p0"] == 0, rep_pkg["issues"]

        appimg_f = pathlib.Path(td) / "Tool.AppImage"
        appimg_f.write_bytes(b"\x7fELF" + b"\x00" * 32)
        rep_ai = run_inspect(appimg_f)
        assert rep_ai["package_kind"] == "linux_installer" and rep_ai["summary"]["p0"] == 0, rep_ai["issues"]
        print("PASS: bare PyInstaller 6+ onedir, .pkg, and .AppImage handled cleanly with 0 P0")


def test_macos_clt_shim_detection() -> None:
    with tempfile.TemporaryDirectory() as td:
        z = pathlib.Path(td) / "mac_clt.zip"
        with zipfile.ZipFile(z, "w") as zf:
            add_zip_file(zf, "MacTool/01_start.command", b"#!/usr/bin/env python3\nprint('hi')\n", mode=0o755)
            add_zip_file(zf, "MacTool/README.txt", b"Extract first. Allow Gatekeeper. Send logs on error.\n")
        rep = run_inspect(z)
        assert any(i["code"] == "MAC_CLT_SHIM_DEPENDENCY" for i in rep["issues"]), rep["issues"]
        print("PASS: macOS Xcode CLT shim shebang detected as P0")


def test_windows_reserved_names_trailing_and_extended_secrets() -> None:
    with tempfile.TemporaryDirectory() as td:
        z = pathlib.Path(td) / "win_edge_and_secrets.zip"
        fake_db = "postgres://admin:S3cr3tPr0d99@db.prod.internal:5432/orders"
        fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEyMzQ1NiJ9.aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456"
        fake_npm = "//registry.npmjs.org/:_authToken=npm_9x8y7z6w5v4u3t2s1r0q"
        with zipfile.ZipFile(z, "w") as zf:
            add_zip_file(zf, "App/01_START.bat", b"@echo off\r\necho ok\r\n")
            add_zip_file(zf, "App/CON.txt", b"reserved device name\r\n")
            add_zip_file(zf, "App/notes. ", b"trailing space\r\n")
            add_zip_file(zf, "App/cfg.py", f'DB = "{fake_db}"\nJWT = "{fake_jwt}"\n'.encode("utf-8"))
            add_zip_file(zf, "App/.npmrc", f"{fake_npm}\n".encode("utf-8"))
        rep = run_inspect(z)
        codes = {i["code"] for i in rep["issues"]}
        for expected in (
            "WIN_RESERVED_DEVICE_NAME",
            "WIN_TRAILING_SPACE_OR_DOT",
            "SECRET_LEAK_DB_CONN_STRING",
            "SECRET_LEAK_JWT_TOKEN",
            "SECRET_LEAK_NPMRC_AUTH_TOKEN",
        ):
            assert expected in codes, f"Missing expected {expected}; got {sorted(codes)}"
        raw_rep = json.dumps(rep)
        for sec in (fake_db, fake_jwt, fake_npm):
            assert sec not in raw_rep, "Raw secret echoed in report!"

        # Placeholder DB URL & jwt.io example must NOT false-positive
        z_ok = pathlib.Path(td) / "win_edge_clean.zip"
        with zipfile.ZipFile(z_ok, "w") as zf:
            add_zip_file(zf, "App/01_START.bat", b"@echo off\r\necho ok\r\n")
            add_zip_file(
                zf,
                "App/README.txt",
                b"Extract all first. Allow SmartScreen More Info -> Run Anyway. Send logs on error.\r\n",
            )
            add_zip_file(
                zf,
                "App/example.py",
                (
                    'DB = "postgres://user:password@localhost:5432/dev"\n'
                    'JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"\n'
                ).encode("utf-8"),
            )
            add_zip_file(zf, "App/.npmrc", b"registry=https://registry.npmmirror.com\n//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n")
        rep_ok = run_inspect(z_ok)
        assert rep_ok["summary"]["p0"] == 0, rep_ok["issues"]
        print("PASS: Windows reserved device names, trailing space/dot, and DB/JWT/.npmrc secret checks work with 0 false positives")


def main() -> int:
    test_vendored_linux_inner_harness_identical()
    test_demo_package_catches_expected_bugs()
    test_clean_english_windows_package_zero_false_positives()
    test_secret_precision_and_no_raw_echo()
    test_dev_paths_windows_macos_linux()
    test_pyinstaller6_bare_onedir_and_installers()
    test_macos_clt_shim_detection()
    test_windows_reserved_names_trailing_and_extended_secrets()
    print("\nALL SMOKE TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
