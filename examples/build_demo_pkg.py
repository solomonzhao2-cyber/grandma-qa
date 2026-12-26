#!/usr/bin/env python3
"""
Generate a synthetic Windows delivery package containing classic cross-platform
packaging bugs so anyone can experience grandma-qa in 5 seconds.
"""

from __future__ import annotations

import argparse
import pathlib
import stat
import zipfile


def add_file(zf: zipfile.ZipFile, arcname: str, data: bytes, mode: int = 0o644) -> None:
    zi = zipfile.ZipInfo(arcname)
    zi.create_system = 3
    zi.compress_type = zipfile.ZIP_DEFLATED
    if not arcname.isascii():
        zi.flag_bits |= 0x0800
    zi.external_attr = (stat.S_IFREG | mode) << 16
    zf.writestr(zi, data)


def build_demo_package(out_path: pathlib.Path) -> pathlib.Path:
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(out_path, "w") as zf:
        # Bug 1: .bat has UTF-8 BOM + LF line endings + non-ASCII text
        add_file(
            zf,
            "DemoInvoiceApp/01_START.bat",
            b"\xef\xbb\xbf@echo off\necho Starting Demo Invoice App (\xe5\x90\xaf\xe5\x8a\xa8\xe4\xb8\xad)...\npython\\python.exe app.py\n",
        )
        # Bug 2: Portable Windows Python bundled WITHOUT vcruntime140.dll
        add_file(zf, "DemoInvoiceApp/python/python.exe", b"MZ\x90\x00" + b"\x00" * 64)
        # Bug 3: Hardcoded developer path + hardcoded LAN IP + web server signal
        add_file(
            zf,
            "DemoInvoiceApp/app.py",
            (
                'import http.server\n'
                'DATA_DIR = "/Users/alex/projects/demo-invoice/data"\n'
                'PEER_API = "http://192.168.1.88:8000"\n'
            ).encode("utf-8"),
        )
        # Bug 4: Real .env leaked into delivery zip
        add_file(zf, "DemoInvoiceApp/.env", b"APP_ENV=development\nDEBUG=true\n")
        # Bug 5: Non-empty SQLite database bundled
        add_file(zf, "DemoInvoiceApp/data/demo.db", b"SQLite format 3\x00" + b"\x00" * 128)
        # Bug 6: macOS junk file leaked
        add_file(zf, "DemoInvoiceApp/.DS_Store", b"\x00\x00\x00\x01Bud1")
        # Bug 7: Cluttered root (6+ items) + incomplete guide missing Extract/SmartScreen/Firewall/Log hints
        add_file(zf, "DemoInvoiceApp/README.txt", b"Double click 01_START.bat to run.\n")
        add_file(zf, "DemoInvoiceApp/notes.txt", b"internal dev notes\n")
        add_file(zf, "DemoInvoiceApp/extra_tool.bat", b"@echo off\r\necho helper\r\n")
    return out_path


def main() -> int:
    parser = argparse.ArgumentParser(description="Build a synthetic demo package with classic bugs for grandma-qa")
    parser.add_argument("--out", default="demo_broken_win_app.zip", help="Output .zip path")
    args = parser.parse_args()
    out = build_demo_package(pathlib.Path(args.out))
    print(f"Generated demo package: {out.resolve()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
