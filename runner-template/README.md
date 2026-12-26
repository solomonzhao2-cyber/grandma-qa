# Private Cloud Runner Template (`grandma-qa-runner`)

Compatible with `grandma-qa` **v1.0.0**.

This directory gives you a **3-step private GitHub Actions runner** so you can smoke-test Windows and Linux x86_64 delivery packages on clean GitHub-hosted VMs without provisioning local VMs.

## Security & Cost Notes

- **Must be PRIVATE**: `scripts/run_cloud_qa.sh` refuses to upload to any repository whose GitHub visibility is not `PRIVATE`.
- **Two-job zero-token isolation**:
  - `stage-input` (`contents: write`) downloads the ephemeral draft release asset, deletes the draft release immediately, and hands off the payload (and trusted `scripts/linux_inner_qa.sh`) via Actions artifact.
  - `windows-qa` / `linux-qa` run with `permissions: {}` (zero repository token privileges).
- **Immediate cleanup**: After downloading the QA report and screenshot, `run_cloud_qa.sh` deletes all run artifacts and deletes the workflow run logs.
- **GitHub Actions minutes**: Private repositories consume free minutes at **2× multiplier on Windows runners** (1× on Linux). A typical run takes ~1–2 minutes.
- **Sensitive internal data**: Even though the repository is private and cleaned immediately, strip real customer/production databases before uploading internal packages.

## 3-Step Setup

1. **Authenticate GitHub CLI** (requires `repo` and `workflow` scopes):
   ```bash
   gh auth login
   ```
2. **Create your own private runner repository and push this template**:
   ```bash
   gh repo create grandma-qa-runner --private --confirm
   cd runner-template
   git init -b main
   git add .
   git commit -m "Initialize private grandma-qa runner (v1.0.0)"
   git remote add origin "https://github.com/$(gh api user --jq .login)/grandma-qa-runner.git"
   git push -u origin main
   ```
3. **Configure `GRANDMA_QA_REPO` (or pass `--repo`)**:
   ```bash
   export GRANDMA_QA_REPO="$(gh api user --jq .login)/grandma-qa-runner"
   ```
   *(Note: Non-interactive agent shells may not load `~/.zshrc`; you can always pass `--repo <owner>/grandma-qa-runner` directly to `scripts/run_cloud_qa.sh`.)*
