# Grandma QA (`grandma-qa`)

[![Smoke Tests](https://github.com/solomonzhao2-cyber/grandma-qa/actions/workflows/ci.yml/badge.svg)](https://github.com/solomonzhao2-cyber/grandma-qa/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](scripts/inspect_package.py)

English | [简体中文](README.zh-CN.md)

**A read-only pre-release QA gate & AI Agent Skill that tests your built delivery packages from a completely non-technical user's ("Grandma's") perspective before you ship them.**

Built for developers who package local web apps, Python/Node tools, PyInstaller/Electron/Tauri bundles, or installers (especially macOS → Windows/Linux cross-platform delivery) and are tired of hearing *"I double-clicked it and nothing happened."*

---

## 30-Second Quick Start (Zero Dependencies CLI)

Works standalone on **macOS, Linux, and Windows** with Python 3.9+ standard library only (no `pip install`, no AI agent required):

```bash
# Try it on a generated demo package with classic cross-platform bugs:
python3 examples/build_demo_pkg.py --out demo_broken_win_app.zip
python3 scripts/inspect_package.py demo_broken_win_app.zip
```

*(On Windows, use `py` instead of `python3`.)*

---

## Why Grandma QA?

Building an app on your dev machine and shipping a zip to a non-technical colleague are two completely different problems:
- `.bat` scripts saved with UTF-8 BOM, LF line endings, or non-ASCII text break silently in Windows `cmd.exe`.
- ZIP archives built on macOS without the UTF-8 `0x0800` flag turn non-ASCII filenames into garbled errors in Windows Explorer.
- macOS `.command` scripts calling system `python3` or `git` pass on your Mac (with Xcode CLT), then pop up an "Install Command Line Developer Tools" wall on a fresh Mac.
- Real `.env` files, hardcoded `/Users/...` or `C:\Users\...` paths, missing `vcruntime140.dll`, missing `+x` permission bits, or 12 confusing files in the package root cause immediate support calls.

**Grandma QA** combines:
1. **Deterministic static checks** (zero-dependency Python stdlib);
2. **Isolated cleanroom execution** (local macOS / local Linux Docker / on-demand private GitHub-hosted Windows & Linux VMs);
3. **Zero-history read-only AI blind review** that produces a **Grandma QA Report** + **Grandma Simplification Checklist**.

---

## Two-Tier Architecture

```mermaid
flowchart LR
    PKG["Built Package<br/>(.zip / .tar.* / .dmg / .pkg / .exe / .msi / .html / dir)"]
    subgraph T1["Tier 1: Local Offline (Default)"]
        A["Stage A: Static Inspector<br/>(inspect_package.py)<br/>SHA256 · UTF-8 · Secrets · Paths · Scripts"]
        B["Stage B: Local macOS Cleanroom<br/>(run_local_cleanroom.sh)<br/>otool · Gatekeeper · .app 8s launch · PGID"]
        C["Stage C: Zero-History Read-Only<br/>Grandma Blind Review + Simplification Checklist"]
        A --> B --> C
    end
    subgraph T2["Tier 2: On-Demand Cleanroom"]
        L["Local Linux Docker<br/>(ubuntu:24.04 · non-root · --network none)"]
        W["Private GitHub Actions VMs<br/>(2-Job permissions:{} · Windows + Edge shot / Linux x86_64)"]
    end
    PKG --> A
    A -. "Optional Linux" .-> L --> C
    A -. "Explicit User Confirm (--yes)" .-> W --> C
```

---

## Host OS × Capability Matrix

| Capability | macOS Host | Linux Host | Windows Host (Native) | Windows Host (WSL2) |
|---|---|---|---|---|
| **Stage A: Static CLI** (`scripts/inspect_package.py`) | ✅ Full | ✅ Full | ✅ Full (`py`) | ✅ Full |
| **Stage B: Local macOS Cleanroom** (`scripts/run_local_cleanroom.sh`) | ✅ Full | ➖ macOS-only | ➖ macOS-only | ➖ macOS-only |
| **Tier 2: Local Linux Docker** (`scripts/run_linux_docker.sh`) | ✅ Docker Desktop | ✅ Native Docker | ➖ Use WSL2 | ✅ Docker |
| **Tier 2: Cloud Windows/Linux VMs** (`scripts/run_cloud_qa.sh`) | ✅ `gh` CLI | ✅ `gh` CLI | ➖ Use WSL2 | ✅ `gh` CLI |
| **AI Agent Skill** (`SKILL.md`) | ✅ Full | ✅ Full | ✅ Stage A + C | ✅ Full |

---

## Using as an AI Agent Skill

`SKILL.md` is written in English and instructs the agent to **always reply and write the Grandma QA Report in the user's language**.

- **Claude Code**:
  ```bash
  git clone https://github.com/solomonzhao2-cyber/grandma-qa.git ~/.claude/skills/grandma-qa
  ```
- **Antigravity**:
  ```bash
  git clone https://github.com/solomonzhao2-cyber/grandma-qa.git ~/.gemini/config/skills/grandma-qa
  ```
- **Cursor / Codex / Other Agents**: Point your agent instructions to `SKILL.md` and optionally export `GRANDMA_QA_HOME=/path/to/grandma-qa`.

Then simply ask your agent:
> `/grandma-qa Please check ~/Desktop/MyApp_Win64.zip before I send it to the team.`

---

## Setting Up Tier 2 Cloud VMs (Optional)

Cloud execution runs on **your own private GitHub repository** via GitHub-hosted Windows and Linux VMs — nothing is ever sent to any third-party service owned by this project.

1. Follow the 3-step guide in [`runner-template/README.md`](runner-template/README.md) to create your private `grandma-qa-runner` repo.
2. Export `GRANDMA_QA_REPO="<your-github-user>/grandma-qa-runner"` (or pass `--repo`).
3. **Privacy & Cost Notice**:
   - Cloud QA uploads your package as an ephemeral draft release to **your private GitHub repo**, downloads the report/screenshot, and immediately deletes the draft release, all artifacts, and the workflow run logs.
   - Strip real customer/production databases before uploading internal packages.
   - Private GitHub Actions repositories consume free minutes at a **2× multiplier on Windows runners** (1× on Linux).

---

## Optional macOS Screenshot Hook (`GRANDMA_QA_UI_HOOK`)

`run_local_cleanroom.sh` works with zero external dependencies. If you want automatic local screenshots of web/HTML apps during Stage B, set:

```bash
export GRANDMA_QA_UI_HOOK="/path/to/your_screenshot_script.py"
```

Hook contract: `<hook> <url_or_html_path> --out-dir <dir>` (exit `0` = OK, exit `1` = rendered with console/page errors).

---

## Security Scope & Honest Limitations

> **Not a Malware Sandbox**: `grandma-qa` is designed to QA **packages you built yourself** before shipping them to non-technical users. It is **not** a malware analysis sandbox for untrusted third-party binaries or adversarial archive payloads (e.g. zip bombs or chained symlink exploits).

**Known coverage limits (always disclosed in every report's transparency table)**:
- Static secret scanning checks plaintext/config files only; it does **not** unpack Electron `.asar` or PyInstaller `PYZ` internal archives.
- GitHub-hosted `windows-latest` VMs preinstall VC++/.NET/JRE/Python/Node, run as Administrator without UAC, use `en-US` locale, and lack MOTW / real-time antivirus / SmartScreen prompts.
- Headless Windows VMs check ports, HTTP responses, exit codes, logs, Edge first-screen renders, and visible error window titles, but cannot guarantee capturing every native GUI dialog.
- macOS `.app` bundles receive an 8-second cold-launch crash test; interactive GUI clicks and `.pkg` wizards are not automated.

---

## Sample Output & Tests

- See [`examples/sample_report.md`](examples/sample_report.md) for a real output generated strictly from `examples/build_demo_pkg.py`.
- Run the smoke test suite locally:
  ```bash
  python3 tests/test_smoke.py
  ```

## License

[MIT](LICENSE)
