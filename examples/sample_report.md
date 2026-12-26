# Grandma QA Report: `demo_broken_win_app.zip`

> Generated strictly from the synthetic demo package created by `python3 examples/build_demo_pkg.py --out demo_broken_win_app.zip`. Zero real business data included.

## 1. One-Line Verdict
- Verdict: `❌ Grandma Will Get Stuck (Reject & Repackage)`
- Key reason: **6 hard P0 blockers** will cause immediate launch failure on a clean Windows PC (`.bat` has UTF-8 BOM + LF + non-ASCII text, portable Python is missing `vcruntime140.dll`, `app.py` hardcodes `/Users/alex/...`, and a real `.env` file was leaked into the archive).
- Zero-mutation SHA256 check: identical before & after (`8fe07bd69448`)

## 2. Honest Coverage Transparency Table
| Dimension | Status | Evidence or Reason |
|---|---|---|
| Archive integrity / UTF-8 / secrets | **Tested** | `inspect_package.py` scanned 9 files; plaintext & config scan only (does not unpack Electron `.asar` / PyInstaller PYZ) |
| Local / Linux Docker / Cloud Windows VM run | **Not Covered** | Tier 1 offline static audit only (Tier 2 cloud Windows VM requires explicit user confirmation) |
| Unicode + space path / duplicate launch / restart | **Not Covered** | Requires Tier 2 cloud Windows VM execution |
| Fresh macOS without Xcode CLT (`python3`/`git`) | **N/A** | Target platform is Windows |
| GUI `.app` clicks / `.pkg` wizard | **N/A** | Target platform is Windows |
| Bare Windows without VC++ / .NET / JRE / UAC | **Static Fallback** | Static check flagged missing `vcruntime140.dll` next to bundled `python.exe` |
| Non-US codepage / real-time Defender / MOTW / SmartScreen | **Not Covered** | Requires real Windows testing or manual verification |

> **1-Minute Manual Pre-Ship Card**: (1) Test sending via your real chat/file channel; (2) Verify the quick-start guide clearly states "Extract All first" and SmartScreen "More Info -> Run Anyway"; (3) For LAN web apps, verify it states "run on one host PC + allow Private & Public firewall".

## 3. Blockers & Friction List

### 🔴 P0 — Hard Blockers (Cannot Open / Crashes / Secret or Data Risk)
1. **`BAT_HAS_BOM`** (`DemoInvoiceApp/01_START.bat`): UTF-8 BOM causes Windows `cmd.exe` to fail on line 1.
2. **`BAT_NON_ASCII`** (`DemoInvoiceApp/01_START.bat`): Non-ASCII text in `.bat` garbles or breaks across Windows locales.
3. **`BAT_NOT_CRLF`** (`DemoInvoiceApp/01_START.bat`): LF line endings can break `cmd.exe` labels and multi-line commands.
4. **`WIN_MISSING_VCRUNTIME`**: Bundled portable `python/python.exe` has no `vcruntime140.dll`; clean Windows PCs will crash on startup.
5. **`HARDCODED_DEV_PATH`** (`DemoInvoiceApp/app.py`): Hardcoded macOS developer path `/Users/alex/` will fail on every other PC.
6. **`REAL_ENV_LEAK`** (`DemoInvoiceApp/.env`): Real `.env` file leaked into the release archive.

### 🟡 P1 — Grandma Will Call You for Help (Confusing Entry / Friction / Jargon)
1. **`ROOT_TOO_CLUTTERED`**: Package root exposes 7 visible items (`01_START.bat`, `python`, `app.py`, `data`, `README.txt`, `notes.txt`, `extra_tool.bat`) including 2 `.bat` files.
2. **`GUIDE_MISSING_KEY_TOPICS`** (`DemoInvoiceApp/README.txt`): Missing "Extract All before running", SmartScreen bypass steps, LAN single-host + firewall reminder, and which log file to send on error.
3. **`GUIDE_ENCODING_NOT_WIN_NOTEPAD`** (`DemoInvoiceApp/README.txt`): Uses bare LF instead of CRLF for legacy Windows Notepad.
4. **`HARDCODED_LAN_IP`** (`DemoInvoiceApp/app.py`): Hardcoded LAN IP `192.168.1.88` will break on other networks.
5. **`MACOS_JUNK_FILES`**: Bundled `DemoInvoiceApp/.DS_Store`.

### ℹ️ Info
- **`BUNDLED_DATABASE_FILE`**: Non-empty `DemoInvoiceApp/data/demo.db` included — confirm it is demo/empty data and not production data before shipping or running cloud QA.

## 4. ✂️ Grandma Simplification Checklist
| Current Manual Step / Trap | Why Non-Technical Users Get Stuck | How to Eliminate or Automate It |
|---|---|---|
| Choose between 7 root files including `01_START.bat`, `extra_tool.bat`, `notes.txt`, and `app.py` | Fear of clicking the wrong file | Move `python/`, `app.py`, `extra_tool.bat` into `_system/` and remove `notes.txt` + `.DS_Store`; leave only `README.txt` and `01_START.bat` at root |
| Run `.bat` directly inside ZIP preview or hit Windows SmartScreen blue screen | Double-clicking inside ZIP fails; SmartScreen scares users into clicking "Don't run" | Put "1. Right-click -> Extract All; 2. SmartScreen -> More Info -> Run Anyway" at the very top of `README.txt` (saved with CRLF) |
| Manually edit hardcoded LAN IP or developer paths | Non-technical users cannot edit `.py` files | Resolve paths relative to script directory and detect LAN IP dynamically at runtime |
| Strip `.env` and test DB manually before zipping | Easy to leak dev settings or real data | Exclude `.env`, `.DS_Store`, and production `.db` files in your build script |

---
Would you like me to update the packaging scripts or quick-start guide based on this checklist?
