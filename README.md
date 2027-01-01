# PolinRider Shield

**Zero-dependency local, Git, extension, full-PC, and CI defense against PolinRider, TasksJacker, BeaverTail, and Contagious Interview developer malware.**

PolinRider Shield stops repository-borne malware **before infected files ever touch your working tree**, blocks local re-injection at commit and push time, scans **VS Code / Cursor / Windsurf** and **Chrome / Chromium / Brave / Edge** extensions for hidden persistence, scans your **entire PC**, and safely **quarantines & surgically removes** detected payloads with one-command rollback.

---

## Why PolinRider Shield?

Developer-targeting supply-chain campaigns (**PolinRider**, **TasksJacker**, **BeaverTail**, **Contagious Interview**) don't stop at a single poisoned JS file — they use multi-layered persistence so cleaning one repo without cleaning the machine triggers re-infection:

- **Git ingress**: `.vscode/tasks.json` (`runOn: folderOpen`), fake `.woff`/`.woff2` font payloads, hidden `init`/`ini`/`ing` loaders, and 2,000-space off-screen padded payloads appended to entrypoints and build configs (`next.config.*`, `vite.config.*`, `tailwind.config.*`).
- **Editor & browser persistence**: rogue or tampered **VS Code / Cursor / Windsurf** extensions and sideloaded **Chrome / Chromium / Brave / Edge** extensions (`Preferences` / `--load-extension`) that silently re-inject payloads and steal credentials/wallets.
- **Stage-3 host artifacts**: `~/.node_modules`, `/tmp/.pip`, tampered `npm`/`corepack` CLIs, `~/.npm-init.js`, live Node/Python C2 processes, and force-push spreading batch scripts.

**PolinRider Shield defends every layer with zero third-party runtime dependencies** (100% Python 3.9+ standard library).

### Demo

![PolinRider Shield live terminal demo: scan, dry-run clean, quarantine & apply, verify clean, extension scan](assets/demo.gif)

---

## Defense Architecture

```
Remote Repo ────▶ [PATH Wrappers] git clone / pull / merge / checkout / switch & gh repo clone
                      │  fetches into isolated temp or Git object DB ONLY
                      │  blocks BEFORE infected files touch your working tree
                      ▼
Working Tree ───▶ [Global Git Hooks] pre-commit / pre-merge-commit / pre-push (+ post-* audit)
                      │  scans staged index blobs & pushed commits, chains repo-local hooks
                      ▼
Extensions ─────▶ [Extension Scanner] VS Code / Cursor / Windsurf / VSCodium + Chrome / Brave / Edge
                      │  detects tampered extensions, sideloaded paths, and --load-extension hijacks
                      ▼
Full PC & Host ─▶ [Watchdog + Machine + Clean] systemd/cron (Linux), launchd (macOS), Task Scheduler (Windows)
                      │  scans entire PC, quarantines malware read-only, surgically cleans infected files
                      ▼
GitHub & CI ────▶ [Branch Rulesets + GitHub Action] lock --on + SARIF 2.1.0 Code Scanning
```

---

## Platform Support

| Feature | Linux (systemd & non-systemd/WSL) | macOS (Apple Silicon & Intel) | Windows (PowerShell, CMD, Git Bash) |
|---|---|---|---|
| `scan`, `history`, `extensions`, `machine`, `clean`, `quarantine` | Full | Full | Full |
| Pre-clone / pre-pull / pre-merge / pre-checkout blocking | `~/.local/bin/{git,gh}` | `~/.local/bin/{git,gh}` | `%LOCALAPPDATA%\polinrider-shield\bin\{git.cmd,git,gh.cmd,gh}` |
| Global Git hooks (`pre-commit`, `pre-push`, …) | Full | Full | Full (Git for Windows MSYS2) |
| Background watchdog (`watchdog --install`) | `systemd --user` + `cron` fallback | `launchd` (`bootstrap`/`bootout`) | Task Scheduler (`schtasks`) |
| Desktop alerts | `notify-send` | `osascript` | PowerShell Toast (`CREATE_NO_WINDOW`) |
| CI tested on GitHub Actions | `ubuntu-latest` (3.11–3.13) | `macos-latest` (3.12) | `windows-latest` (3.12) |

For full OS-specific setup instructions, PATH commands, and troubleshooting, see **[docs/SETUP.md](docs/SETUP.md)**.

---

## Quick Start

### 1. Install

```bash
# Recommended: pipx
pipx install git+https://github.com/Emerald-dev0/polinrider-shield.git

# Or with uv
uv tool install git+https://github.com/Emerald-dev0/polinrider-shield.git

# Or from a local checkout
git clone https://github.com/Emerald-dev0/polinrider-shield.git
cd polinrider-shield
python3 -m pip install -e .
```

Both `polinrider-shield` and the short alias `shield` are installed.

### 2. Enable Full Local Protection (One Command)

```bash
polinrider-shield install
polinrider-shield doctor --strict
```

`install` automatically configures:
1. **Global Git hooks** (`~/.shield/hooks` via `core.hooksPath`)
2. **Zero-overhead PATH wrappers** (`git` / `git.cmd` and `gh` / `gh.cmd` — normal commands like `git status`, `diff`, `log`, `add` pass directly to real `git` with zero Python startup)
3. **Background host + extension watchdog** running every 15 minutes (Linux `systemd --user`/`cron`, macOS `launchd`, Windows Task Scheduler)

If `doctor` reports that the wrapper directory isn't first on your `PATH`, it prints the exact command for your shell (`~/.bashrc`, `~/.zshrc`, or PowerShell).

### 3. Lock Your GitHub Repos Against Force-Pushes

```bash
polinrider-shield lock          # inspect current lock status
polinrider-shield lock --on     # block force-pushes across all admin repos
```

---

## Scanning Your PC, Extensions & Repositories

### Scan Repositories & Git History

```bash
# Scan current folder or specific local paths
polinrider-shield scan .
polinrider-shield scan ~/projects/app-a ~/projects/app-b

# Scan a GitHub repository across all branches (isolated bare shallow clone)
polinrider-shield scan owner/repo

# Scan every GitHub repository you have push access to
polinrider-shield scan mine

# Forensic scan of every distinct reachable blob in Git commit history
polinrider-shield history . --ref HEAD
polinrider-shield history . --fail-on-any --format json

# Output JSON or SARIF 2.1.0 for CI / GitHub Code Scanning
polinrider-shield scan . --format json
polinrider-shield scan . --format sarif --output results.sarif
```

### Scan VS Code & Chrome/Chromium Extensions

```bash
polinrider-shield extensions
polinrider-shield extensions --format json -o extensions.json
```

Inspects:
- **Editors**: VS Code, VS Code Insiders, VSCodium/OSS, VS Code Server, Cursor, Windsurf, Antigravity, Trae, Kiro, Qoder, Positron, Void.
- **Browsers**: Google Chrome, Chromium, Brave, Microsoft Edge, Vivaldi, Opera, Arc (including Flatpak & Snap installs), installed profile extensions, hidden unpacked/sideloaded paths in `Preferences`/`Secure Preferences`, and Linux `.desktop` `--load-extension` hijacks.

### Scan Your Entire PC

```bash
# Host artifacts + VS Code/Chrome extensions + all projects under $HOME
polinrider-shield machine

# Full-PC scan across all readable local drives/roots (safely skips /proc, /sys, C:\Windows, etc.)
polinrider-shield machine --full
polinrider-shield machine --full --format json -o pc-audit.json
```

---

## Removing Malware Safely (Quarantine & Surgical Clean)

`polinrider-shield clean` runs in **safe dry-run mode by default** — nothing is modified or deleted until you pass `--apply`. Every modified or removed artifact is first backed up read-only (`0400`) inside `~/.shield/quarantine/<run-id>/` with a SHA-256 `manifest.json`.

```bash
# 1. Preview what will be removed or surgically cleaned (dry run)
polinrider-shield clean .
polinrider-shield clean --machine
polinrider-shield clean --machine --full

# 2. Apply cleanup with automatic quarantine backups & post-clean verification
polinrider-shield clean . --apply
polinrider-shield clean --machine --apply
polinrider-shield clean --machine --full --apply --kill-processes
```

### How Smart Remediation Works
- **Quarantines & removes pure malware**: Stage-3 `~/.node_modules`, `/tmp/.pip`, BeaverTail lockfiles, `~/.npm-init.js`, `branch_structure.json`, spreading `.bat` scripts, fake `.woff`/`.woff2` font payloads, malicious `node_modules/<pkg>`, and infected VS Code or Chrome extension folders.
- **Surgically cleans infected source & config files** (preserving your code): strips off-screen padded payload tails (`PR-004`), unused `createRequire` ESM preambles (`PR-006`), standalone injected payload lines (`PR-001`), malicious `folderOpen` tasks in `.vscode/tasks.json`, unsafe `task.allowAutomaticTasks`/`NODE_OPTIONS` in `.vscode/settings.json`, malicious dependencies/scripts in `package.json`, and bad lines in `.gitignore`/`.npmrc` — then **re-scans the cleaned file automatically** to confirm zero findings remain.
- **Quarantine rollback & management**:

```bash
polinrider-shield quarantine list
polinrider-shield quarantine restore <run-id>   # restore original files if needed
polinrider-shield quarantine purge <run-id>     # permanently delete quarantined malware
```

---

## GitHub Action (CI & Code Scanning)

Zero-install composite action — runs directly on Ubuntu, macOS, and Windows GitHub runners:

```yaml
name: PolinRider Integrity Gate

on: [push, pull_request]

permissions:
  contents: read
  security-events: write

jobs:
  polinrider-shield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - id: shield
        uses: Emerald-dev0/polinrider-shield@v1
        with:
          mode: both
          sarif-file: polinrider.sarif

      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: ${{ steps.shield.outputs.sarif-file }}
```

**Action outputs:** `infected` (`true`/`false`), `findings-count`, `history-findings-count`, and `sarif-file`, plus an automatic Markdown table in the GitHub Actions Job Summary (`write-summary: true`).

---

## Detection Rules (18 Built-In Rules)

Run `polinrider-shield rules` (or `polinrider-shield rules --format json`) to inspect all rules.

| Rule ID | Severity | Category | What it detects |
|---|---|---|---|
| `PR-001` | CRITICAL | signature | Known PolinRider, TasksJacker, and BeaverTail payload markers, campaign tags, and C2 bootstrapper domains |
| `PR-002` | CRITICAL | signature | `branch_structure.json` propagation metadata and `.gitignore` entries hiding spreading batch scripts |
| `PR-003` | CRITICAL | signature | Windows spreading scripts (`temp_auto_push.bat`, `temp_interactive_push.bat`, `LAST_COMMIT_DATE`) |
| `PR-004` | HIGH | obfuscation | Off-screen horizontal whitespace padding (100+ spaces before code, or 80+ spaces in executed build configs) |
| `PR-005` | HIGH | obfuscation | `eval(...)` or `new Function(...)` executing `atob`, `Buffer.from(..., 'base64')`, or `String.fromCharCode` |
| `PR-006` | HIGH | obfuscation | Unused CommonJS `createRequire` shim spliced into an ES module (surviving preamble after partial cleanup) |
| `PR-007` | HIGH | obfuscation | Writes to `global.require`, `global.module`, `global.__dirname`, or `global.__filename` |
| `PR-008` | HIGH | obfuscation | Abnormally long (>1500 char) non-minified source lines containing obfuscation or non-media base64 blobs |
| `VSC-001` | CRITICAL | ide | `.vscode/tasks.json` running shell/runtime commands automatically on `folderOpen` |
| `VSC-002` | HIGH | ide | `.vscode/settings.json` forcing `task.allowAutomaticTasks` on or injecting `NODE_OPTIONS` into terminals |
| `VSC-003` | HIGH | ide | Malicious obfuscated execution or piped remote scripts in `.devcontainer` or `.cursor` configs |
| `NPM-001` | CRITICAL | supply-chain | Known malicious packages in `package.json`, lockfiles, or installed `node_modules` |
| `NPM-002` | CRITICAL | supply-chain | `package.json` scripts launching hidden decoy loaders (`node init`, `.vscode/`, `fonts/`) or obfuscated lifecycle commands |
| `NPM-003` | HIGH | supply-chain | `.npmrc` / `.yarnrc.yml` configuring `onload-script` or custom `script-shell` |
| `AST-001` | CRITICAL | masquerade | Code pretending to be a font (strict per-extension magic bytes, Git LFS allowed) or malicious decoy `init`/`ini`/`ing` files |
| `GIT-001` | HIGH | git | Payloads, off-screen padding, or obfuscated execution inside `.husky/`, `.githooks/`, or `.github/workflows/` |
| `EXT-001` | CRITICAL | extension | Tampered or rogue sideloaded VS Code / Cursor / Windsurf / VSCodium editor extensions |
| `EXT-002` | CRITICAL | extension | Tampered or sideloaded Chrome / Chromium / Brave / Edge / Vivaldi / Opera / Arc browser extensions & `--load-extension` hijacks |

---

## Customization

- **Project allowlist (`.shieldignore`)**: suppress verified false positives via `path/glob` or `RULE-ID:path/glob` (see `.shieldignore.example`). Untrusted remote `.shieldignore` files are **never** honored during incoming `clone`/`pull`/`merge`/`checkout` scans.
- **Custom IOC feeds**: drop JSON at `~/.shield/custom-iocs.json` (auto-loaded) or pass `--iocs path/to/iocs.json` with `packages`, `domains`, `c2_ips`, `payload_patterns`, `process_patterns`.
- **Intentional forensic override**: `SHIELD_ALLOW_INFECTED=1 git clone <url>` (Unix) or `$env:SHIELD_ALLOW_INFECTED=1; git clone <url>` (PowerShell).
- **Full command reference, setup, and incident runbook**: see **[docs/SETUP.md](docs/SETUP.md)**, **[SECURITY.md](SECURITY.md)**, and **[CONTRIBUTING.md](CONTRIBUTING.md)**.

---

## License

MIT — see [LICENSE](LICENSE).
