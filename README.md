<div align="center">

<img src="src-tauri/icons/128x128@2x.png" width="96" alt="Secure Backup logo" />

# Secure Backup

**Encrypted backups you can actually restore.**

Secure Backup encrypts your folders on your own computer, keeps verified snapshots locally, and can store an encrypted off-site copy in your Google Drive. Restores check every file before writing it, so you never get back silently corrupted data.

[![CI](https://github.com/abdulwalidal/secure-backup/actions/workflows/ci.yml/badge.svg)](https://github.com/abdulwalidal/secure-backup/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021-orange.svg)](https://www.rust-lang.org/)
[![Tauri 2](https://img.shields.io/badge/Tauri-2-24c8db.svg)](https://tauri.app/)

[Website](https://secure-backup-site.vercel.app) · [Getting started](#getting-started) · [How it works](docs/HOW_IT_WORKS.md) · [Report a bug](https://github.com/abdulwalidal/secure-backup/issues/new/choose)

<img src="docs/screenshots/dashboard.png" alt="Secure Backup dashboard" width="900" />

</div>

> [!WARNING]
> Secure Backup is in early development and has **not** had an independent security audit. Keep a second, independent backup of anything important.

## Why Secure Backup?

Most people never find out whether their backups work until the day they need them. Common complaints about existing tools:

- **"It backed up fine, but it won't restore."** Many tools never verify restores, or depend on a local database that has to be rebuilt (sometimes for days) after a crash.
- **"I don't trust the cloud with my files."** Syncing a folder to Google Drive or Dropbox gives the provider readable copies of everything.
- **"Command-line tools are too complicated."** Restic and Borg are excellent, but they're hard to use for people who just want their folders safe.

Secure Backup is built around three ideas:

1. **Encrypt before anything leaves your machine.** AES-256-GCM with an Argon2id-derived key; the cloud only ever sees ciphertext with random file names.
2. **Snapshots are self-contained.** Each snapshot carries its own encrypted manifest. If your computer dies, connect Google Drive on a new one, click *Rebuild Catalog*, and restore. There's no database you have to rebuild first.
3. **Every restore is verified.** Each file is authenticated chunk by chunk and its SHA-256 compared with the manifest *before* it is written. Tampered or corrupted data is rejected, never restored.

## Features

| | |
|---|---|
| 🔐 **Client-side encryption** | AES-256-GCM, Argon2id key derivation, streaming 1 MiB chunks (memory use stays flat for any file size) |
| ✅ **Verified restores** | Per-chunk authentication plus a SHA-256 check for every file; protection against swapped or downgraded manifests |
| ☁️ **Google Drive off-site copy** | Uploads to a private *Secure Backup Vault* folder; resumable uploads for large files; the app can only see files it created (`drive.file` scope) |
| 🧭 **Disaster recovery** | Rebuild your snapshot list from Google Drive on a brand-new machine, then restore |
| 🧹 **Smart exclusions** | Skips `node_modules`, `.git`, build folders and OS junk by default; add your own glob patterns like `*.log` or `docs/*.tmp` |
| 🛟 **Safe restore options** | *Skip* existing files (default), *Keep Both* (`name (restored 1).ext`) or *Overwrite* with confirmation |
| 🔑 **Passphrase tools** | Strong passphrase generator and a "test passphrase" check before you restore |
| 🖥️ **Native and lightweight** | Rust core with a Tauri 2 desktop shell: small download, low memory use |

## Screenshots

| Backup history | Restore with verification |
|---|---|
| <img src="docs/screenshots/history.png" alt="Backup history" /> | <img src="docs/screenshots/restore.png" alt="Restore screen" /> |
| **Backup complete and synced** | **Settings and Google Drive** |
| <img src="docs/screenshots/backup-complete.png" alt="Backup complete" /> | <img src="docs/screenshots/settings.png" alt="Settings" /> |

## Getting started

### Download

Prebuilt installers are published on the [Releases](https://github.com/abdulwalidal/secure-backup/releases) page once a version is tagged:

| Platform | Package | Status |
|---|---|---|
| Linux (x86_64) | `.deb`, `.AppImage` | Supported |
| Windows 10 / 11 (x86_64) | `.msi`, `.exe` (NSIS) | Supported |
| macOS 11+ | `.dmg` | Builds, not yet tested |

### Build from source

**1. Install the prerequisites for your platform.**

<details open>
<summary><b>Linux (Debian / Ubuntu)</b></summary>

```bash
sudo apt update
sudo apt install -y build-essential curl wget file libssl-dev libxdo-dev \
  libwebkit2gtk-4.1-dev libayatana-appindicator3-dev librsvg2-dev
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh   # Rust
# Node.js 20 LTS or newer: https://nodejs.org or your package manager
```

For Fedora, Arch and others, see the [Tauri Linux prerequisites](https://v2.tauri.app/start/prerequisites/#linux).
</details>

<details>
<summary><b>Windows 10 / 11</b></summary>

1. **Microsoft C++ Build Tools.** Install [Build Tools for Visual Studio](https://visualstudio.microsoft.com/visual-cpp-build-tools/) and tick **"Desktop development with C++"**. This is the compiler Rust needs. You do **not** need full Visual Studio, and VS Code is only an optional editor.
2. **WebView2.** Already installed on Windows 10 (1803+) and Windows 11. If not, get the [Evergreen Bootstrapper](https://developer.microsoft.com/microsoft-edge/webview2/).
3. **Rust.** Run [rustup-init.exe](https://rustup.rs/) and accept the default `stable-msvc` toolchain.
4. **Node.js 20 LTS or newer** from [nodejs.org](https://nodejs.org).
5. **Git** from [git-scm.com](https://git-scm.com/download/win).

Restart your terminal after installing so `cargo`, `node` and `npm` are on your `PATH`.
</details>

<details>
<summary><b>macOS</b></summary>

```bash
xcode-select --install
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
brew install node
```
</details>

**2. Clone and run.**

```bash
git clone https://github.com/abdulwalidal/secure-backup.git
cd secure-backup
npm ci
npm run tauri dev          # starts the app with hot reload
```

**3. (Optional) Enable Google Drive.** Copy `src-tauri/.env.example` to `src-tauri/.env` and add a Google OAuth *Desktop app* client ID and secret, or paste your own client later under **Settings → Advanced**. Step-by-step guide: [docs/GOOGLE_OAUTH_SETUP.md](docs/GOOGLE_OAUTH_SETUP.md).

**4. Build installers.**

```bash
npm run tauri build
```

Installers are written to `src-tauri/target/release/bundle/` (`deb/`, `appimage/` on Linux; `msi/`, `nsis/` on Windows; `dmg/` on macOS).

## Using Secure Backup

1. **Back up.** On the **Dashboard**, choose a folder, keep encryption on, enter or generate a passphrase, and click **Create Snapshot**. Store your passphrase somewhere safe: it cannot be recovered.
2. **Go off-site.** Connect Google Drive in **Settings**. Encrypted snapshots upload automatically; you can also click **Sync Cloud** in **Backup History**.
3. **Restore.** Open **Restore**, pick a snapshot and a destination, choose what happens to existing files, test the passphrase, and click **Execute Restore**.
4. **New computer?** Install Secure Backup, connect the same Google account, click **Rebuild Catalog** in Settings, then restore from **Google Drive**.

Your data lives in:

| | Linux | Windows |
|---|---|---|
| Snapshots | `~/.local/share/secure-backup/backups` | `%LOCALAPPDATA%\secure-backup\backups` |
| Catalog database | `~/.local/share/secure-backup/backup.db` | `%APPDATA%\secure-backup\backup.db` |

## Security at a glance

- **What the cloud sees** for encrypted snapshots: random file names (`<uuid>.enc`), ciphertext, file sizes, upload times and your Google account email. File names, folder structure and contents stay private.
- **What protects you:** AES-256-GCM, Argon2id (19 MiB, 2 passes), per-file subkeys, authenticated chunk ordering, SHA-256 verification, path-traversal checks on restore, and a strict Content Security Policy in the app.
- **What it does not protect against:** malware or someone with admin access on your computer, or a forgotten passphrase.
- **Unencrypted snapshots** are supported for local use but are never uploaded automatically.

Full details: [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) · Vulnerability reports: [SECURITY.md](SECURITY.md)

## Project structure

```
secure-backup/
├── src/                     React 19 + TypeScript UI (Vite, Tailwind CSS)
│   ├── components/          Dashboard, Backup History, Restore, Settings
│   └── services/tauri.ts    Typed wrappers around the Rust commands
├── src-tauri/               Rust core (Tauri 2)
│   └── src/
│       ├── backup/          Scanning, exclusions, snapshot creation
│       ├── encryption/      Argon2id, AES-256-GCM, SECBKP01/02 formats
│       ├── restore/         Verified restore, conflict policies
│       ├── cloud/           Google Drive OAuth, upload, discovery
│       └── db/              SQLite catalog
└── docs/                    Technical docs, OAuth setup, screenshots
```

## Development

```bash
cargo test   --manifest-path src-tauri/Cargo.toml                          # 114 tests
cargo clippy --manifest-path src-tauri/Cargo.toml --all-targets -- -D warnings
cargo fmt    --manifest-path src-tauri/Cargo.toml --all -- --check
npm run build                                                              # typecheck + bundle
```

CI runs all of these on every pull request. See [CONTRIBUTING.md](CONTRIBUTING.md) for the workflow.

## Roadmap

Planned next: scheduled backups, incremental snapshots (only changed files), retention rules, automatic restore checks, and more storage providers. See [ROADMAP.md](ROADMAP.md) and the [issue tracker](https://github.com/abdulwalidal/secure-backup/issues).

## License

[MIT](LICENSE)
