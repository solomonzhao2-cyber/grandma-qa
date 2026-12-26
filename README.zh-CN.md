# 老奶奶验收包 (`grandma-qa`)

[![Smoke Tests](https://github.com/solomonzhao2-cyber/grandma-qa/actions/workflows/ci.yml/badge.svg)](https://github.com/solomonzhao2-cyber/grandma-qa/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue.svg)](scripts/inspect_package.py)

[English](README.md) | 简体中文

**发包前最后一道只读出厂盲测门禁 & AI Agent Skill**：站在完全不懂电脑的“老奶奶”视角，把你打好的桌面软件、内网 Web 应用或安装器成品过一遍，揪出跨平台翻车点、路径/编码雷区、隐私泄露与一切多余操作步骤，输出《老奶奶验收报告》与《老奶奶减法清单》。

---

## 30 秒零依赖上手（无需装 AI 也能直接当 CLI 用）

仅依赖 Python 3.9+ 标准库，在 **macOS / Linux / Windows** 全平台开箱即跑：

```bash
# 生成一个自带经典跨平台雷区的演示包并立刻体检：
python3 examples/build_demo_pkg.py --out demo_broken_win_app.zip
python3 scripts/inspect_package.py demo_broken_win_app.zip
```

*（Windows 下将 `python3` 替换为 `py` 即可。）*

---

## 解决什么痛点？

在自己电脑上跑通代码，和打包发给不懂电脑的同事能顺利打开，中间隔着一堆隐形坑：
- `.bat` 带 UTF-8 BOM、LF 换行或中文，在 Windows `cmd.exe` 里直接报错乱码；
- macOS 打出的 `.zip` 缺 UTF-8 `0x0800` 标志，Windows 资源管理器解压直接乱码或报错；
- macOS `.command` 裸调系统 `python3`/`git`，在没装 Xcode 命令行工具的裸 Mac 上直接弹窗卡死；
- 误把真实 `.env`、`/Users/...` 或 `C:\Users\...` 本机路径、真实业务 `.db` 数据库打进包里；
- 缺 `vcruntime140.dll`、脚本丢 `+x` 权限、根目录平铺十几个英文文件、说明书没写“先全部解压”……

**`grandma-qa`** 把 **确定性静态脚本 + 三端洁净室实跑 + 零历史只读盲测** 串成一条闭环流水线。

---

## 两档架构

- **第一档（默认必跑，本机离线零费用）**：
  - **关卡 A**（`scripts/inspect_package.py`）：纯标准库静态体检（原包前后 SHA256 零污染、UTF-8 编码、路径/软链熔断、密钥与非空 `.db` 提醒、脚本语法/权限/CLT 依赖、说明书检查）。
  - **关卡 B**（`scripts/run_local_cleanroom.sh`，仅 macOS）：在中文+空格隔离路径中查 `otool -L`、模拟 Gatekeeper、`.app` 8 秒冷启动防闪退、重复启动防呆与重启幂等。
  - **关卡 C**：派生零历史只读子代理，只看证据目录走完小白 5 步心智，产出分级卡死清单与《老奶奶减法清单》。
- **第二档（按需明确确认后开启）**：
  - **本机 Linux Docker**（`scripts/run_linux_docker.sh`）：在纯净 `ubuntu:24.04` 断网、非 root 环境下实跑并验证重启幂等。
  - **GitHub 托管 Windows / Linux 虚拟机**（`scripts/run_cloud_qa.sh`）：依托**你自己名下的私有 GitHub 仓库**，双 Job 隔离（执行 Job 设为 `permissions: {}` 零仓库权限），在 Windows 托管 VM 下实跑 `zip` / 单文件便携 `.exe` / `.msi` / 单页 `.html`，用无头 Edge 截首屏图，拉回证据后立刻清空全部云端产物与日志。

---

## 宿主机 OS × 能力矩阵

| 能力 | macOS 宿主机 | Linux 宿主机 | Windows 原生 | Windows WSL2 |
|---|---|---|---|---|
| **关卡 A：独立静态 CLI** (`scripts/inspect_package.py`) | ✅ 完整支持 | ✅ 完整支持 | ✅ 完整支持 (`py`) | ✅ 完整支持 |
| **关卡 B：本机 macOS 洁净室** (`scripts/run_local_cleanroom.sh`) | ✅ 完整支持 | ➖ 仅 macOS | ➖ 仅 macOS | ➖ 仅 macOS |
| **第二档：本机 Linux Docker** (`scripts/run_linux_docker.sh`) | ✅ Docker Desktop | ✅ 原生 Docker | ➖ 请用 WSL2 | ✅ Docker |
| **第二档：云端 Windows/Linux VM** (`scripts/run_cloud_qa.sh`) | ✅ `gh` CLI | ✅ `gh` CLI | ➖ 请用 WSL2 | ✅ `gh` CLI |
| **AI Agent 技能** (`SKILL.md`) | ✅ 完整支持 | ✅ 完整支持 | ✅ 关卡 A + C | ✅ 完整支持 |

---

## 作为 AI Agent 技能安装

`SKILL.md` 用英文编写主体并内置语言自适应规则——**你用中文提问，Agent 会全程用中文输出《老奶奶验收报告》**。

- **Claude Code**：
  ```bash
  git clone https://github.com/solomonzhao2-cyber/grandma-qa.git ~/.claude/skills/grandma-qa
  ```
- **Antigravity**：
  ```bash
  git clone https://github.com/solomonzhao2-cyber/grandma-qa.git ~/.gemini/config/skills/grandma-qa
  ```
- **Cursor / Codex / 其他 Agent**：引导读取本仓库的 `SKILL.md`，可选设置 `GRANDMA_QA_HOME=/path/to/grandma-qa`。

安装后直接对 Agent 说：
> `/grandma-qa 帮我验一下 ~/Desktop/MyApp_Win64.zip`

---

## 第二档云端 VM 配置（可选）

按 [`runner-template/README.md`](runner-template/README.md) 3 步建好你自己的私有 `grandma-qa-runner` 仓库后，设置环境变量即可：

```bash
export GRANDMA_QA_REPO="<你的GitHub用户名>/grandma-qa-runner"
```

- **隐私与费用提醒**：云端模式会把包临时上传至**你的私有 GitHub 仓库**并跑完秒删；若包内含真实生产业务数据，请先换成空库包再测。GitHub 私有库的 Windows 托管 Runner 按 **2 倍**消耗 Actions 免费分钟数。
- **可选本机截图插件**：如希望 macOS 关卡 B 自动截 Web/HTML 首屏图，可设置 `GRANDMA_QA_UI_HOOK="/path/to/hook.py"`（约定参数 `<hook> <url或html路径> --out-dir <目录>`，退出码 `0`=正常、`1`=有前端报错）。

---

## 安全定位与诚实覆盖边界

> **声明：不是恶意软件/病毒沙箱**。`grandma-qa` 用于验收**开发者自己打好的发布包**，不以防御恶意攻击者构造的病毒或红队载荷（如压缩炸弹、多跳软链攻击）为目标。

**无法自动覆盖、发包前请花 1 分钟人工核对的项**：
1. **国内传输与杀软**：微信发给自己小号看 `.zip` 会不会被改后缀 `.zip.1`；360 / 火绒 / SmartScreen 蓝框实时拦截。
2. **托管 VM 局限**：GitHub `windows-latest` 预装了 VC++/.NET/JRE/Python/Node 且默认管理员无 UAC、英文 `en-US` 代码页、无 MOTW 标记。
3. **打包内部归档与 GUI 交互**：静态扫描不解包 Electron `.asar` / PyInstaller PYZ 内部归档；macOS `.app` 只测 8 秒冷启动防闪退，不自动点击按钮。

---

## 示例输出与自动化测试

- 由纯演示包生成的完整样例报告见 [`examples/sample_report.md`](examples/sample_report.md)（零真实业务数据）。
- 运行回归测试：
  ```bash
  python3 tests/test_smoke.py
  ```

## 开源协议

[MIT](LICENSE)
