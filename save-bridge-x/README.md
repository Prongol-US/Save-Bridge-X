# save-bridge-x

A lightweight, GitHub-ready Python CLI and desktop utility for scanning, inspecting, and safely backing up local Windows Xbox save caches (`SystemAppData\wgs`), plus working with Xbox Live OAuth Device Code authentication and Connected Storage REST requests (`titlestorage.xboxlive.com`).

## Features

- **Zero mandatory runtime dependencies** for local scanning, WGS binary inspection, SHA-256 backups, restores, CLI, and Tkinter GUI (stdlib only).
- **Safe backups (`backup.py`)**: Timestamped snapshots with `manifest.json`, streaming SHA-256 verification, symlink rejection, path-traversal guards, atomic `.tmp` + `os.replace()` writes, and automatic pre-restore backup before overwriting non-empty directories.
- **WGS inspector (`wgs_parser.py`)**: Scans `%LOCALAPPDATA%\Packages\*\SystemAppData\wgs` (or any custom test root), ignores the staging `t/` folder, parses `containers.index` and `container.<N>` manifests, and flags trailing bytes when a game uses a different GDK schema variant.
- **Xbox Live & Connected Storage client (`xbox_client.py`)**: Passwordless Microsoft OAuth 2.0 Device Code flow, optional ECDSA P-256 Proof-of-Possession signing (`[xbox]` extra), XASU → XSTS exchange, Title Hub discovery, strict HTTPS host allowlist, redacted headers/`__repr__`, `lock()` context manager that releases `/lock` in `finally`, and mandatory `confirm_write=True` before any `PUT`/`DELETE`/`POST`/`PATCH`.
- **Automated cloud save pull (`xbox_client.py` + `web_ui.py`)**: Strictly read-only (`GET` only, no `/lock`) discovery and download pipeline across containers → atom maps → save blobs, with path-traversal filtering, per-file SHA-256 checksums, and ZIP bundle export containing `manifest.json`.
- **Optional Tkinter GUI (`gui.py`)**: Non-blocking worker threads for scanning, snapshotting, auth, and REST calls, with graceful fallback in headless environments.

## Repository Layout

```text
save-bridge-x/
├── .gitignore
├── pyproject.toml
├── README.md
├── src/
│   └── save_bridge_x/
│       ├── __init__.py
│       ├── __main__.py
│       ├── backup.py
│       ├── wgs_parser.py
│       ├── xbox_client.py
│       ├── cli.py
│       └── gui.py
└── tests/
    ├── test_backup.py
    ├── test_wgs_parser.py
    └── test_xbox_client.py
```

## Setup

### Quick Launch on Windows
Double-click **`start.bat`** inside `save-bridge-x/`. On first run it creates `.venv`, installs the package with optional ECDSA signing (`[xbox]`), and launches the **exact same Connected Storage Workbench UI** inside a standalone Microsoft Edge (or Chrome) app window—no browser tabs, no URL bar, and no Node.js required.

*(Falls back cleanly offline using `PYTHONPATH=src` if `pip` cannot reach PyPI. Pass `save-bridge-x gui --classic` if you prefer the legacy Tkinter window.)*

### Manual Setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate

pip install -e ".[dev]"

# Optional: enable ECDSA P-256 Proof-of-Possession signing for live Xbox Live calls
pip install -e ".[xbox,dev]"
```

Set your public Microsoft OAuth app client ID in your environment when using Device Code sign-in (never hardcode secrets or client IDs in source files):

```bash
# PowerShell
$env:SAVE_BRIDGE_X_CLIENT_ID = "your-public-client-id"

# bash / zsh
export SAVE_BRIDGE_X_CLIENT_ID="your-public-client-id"
```

## CLI Usage

```bash
# Scan %LOCALAPPDATA%\Packages\*\SystemAppData\wgs (or pass --root for a custom path)
save-bridge-x scan
save-bridge-x scan --root "D:\TestPackages" --json

# Inspect a containers.index file or a WGS user subfolder
save-bridge-x inspect "C:\Users\You\AppData\Local\Packages\<PFN>\SystemAppData\wgs\<user_hex>"

# Create a SHA-256-verified timestamped snapshot
save-bridge-x snapshot "C:\Users\You\AppData\Local\Packages\<PFN>\SystemAppData\wgs" --out .\backups --label my_game

# Verify without writing (dry run), then restore
save-bridge-x restore ".\backups\my_game_20261223T120000Z_ab12cd" ".\restore_target" --dry-run
save-bridge-x restore ".\backups\my_game_20261223T120000Z_ab12cd" ".\restore_target" --overwrite

# Launch the optional desktop GUI
save-bridge-x gui

# Automated read-only cloud save pull (requires SAVE_BRIDGE_X_CLIENT_ID)
save-bridge-x pull --scid 00000000-0000-0000-0000-000000000000 --out .\backups
save-bridge-x pull --max-titles 5 --out .\backups
```

You can also invoke the CLI via `python -m save_bridge_x <command>`.

## How Local `wgs` Backups Work

1. `create_snapshot()` copies every regular file from the source directory into `<backup_root>/<label>_<UTC_TIMESTAMP>_<rand>/data/` using atomic temp files with `fsync`.
2. It writes `manifest.json` containing the relative POSIX path, byte size, and SHA-256 digest of every file.
3. Before writing a single byte during restore, `restore_snapshot()` verifies every file's path, size, and checksum. It refuses to overwrite a non-empty destination unless `--overwrite` is set, and automatically captures a `pre_restore` snapshot first when overwriting.
4. Always **close the game completely** on PC and **force-quit** it on Xbox Series X|S (do not leave it suspended in Quick Resume) before restoring or modifying save files.

## Xbox Connected Storage & Token Limitations

- **No public third-party save impersonation API**: While a consumer Xbox Live XSTS token typically succeeds against `titlehub.xboxlive.com` (Title ID, SCID, PFN lookup), `titlestorage.xboxlive.com/connectedstorage/...` writes enforce title-scoped, device, and sandbox claims and commonly return **`HTTP 403 Forbidden`** for restricted or console-only retail titles.
- **Lock semantics**: Leaving a cloud `/lock` unreleased causes *"Your other device is taking a long time to sync"* (`HTTP 423`). Always use `with client.lock(scid, confirm_write=True):` so `DELETE .../lock` executes in `finally`.
- **Use at your own risk**: Third-party cloud save manipulation is unsupported by Microsoft and game publishers. Test edits only on manual slots and keep clean offline backups.

## Running Tests

All unit tests run completely offline using temporary directories and mocked HTTP transports:

```bash
pytest
# Or without pytest installed:
PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

MIT
