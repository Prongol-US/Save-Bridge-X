"""Command-line interface (`save-bridge-x`) for scanning, inspecting, backing up, and restoring saves."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .backup import BackupError, create_snapshot, restore_snapshot, verify_snapshot
from .wgs_parser import WgsParseError, inspect_wgs_user_dir, parse_containers_index, scan_wgs_packages


def _print_json(payload: object) -> None:
    print(json.dumps(payload, indent=2))


def _cmd_scan(args: argparse.Namespace) -> int:
    root = Path(args.root) if args.root else None
    packages = scan_wgs_packages(root)
    if args.json:
        _print_json([pkg.to_dict() for pkg in packages])
        return 0

    if not packages:
        print("No local SystemAppData\\wgs directories found.")
        return 0

    for pkg in packages:
        idx_label = "containers.index found" if pkg.has_containers_index else "no containers.index"
        print(f"{pkg.package_family_name} ({pkg.total_bytes:,} bytes · {idx_label})")
        print(f"  wgs: {pkg.wgs_dir}")
        for user_dir in pkg.user_dirs:
            print(f"  user: {user_dir}")
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    target = Path(args.path)
    try:
        if target.is_file():
            result: object = parse_containers_index(target).to_dict()
        else:
            result = inspect_wgs_user_dir(target)
    except WgsParseError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        _print_json(result)
        return 0

    if isinstance(result, dict) and "entries" in result:
        print(f"Index version: {result['version']} · Containers: {result['container_count']}")
        print(f"Exact parse: {result['is_exact_parse']} (trailing bytes: {result['trailing_bytes']})")
        for entry in result["entries"]:  # type: ignore[index]
            print(
                f"  - {entry['name'] or entry['alt_name']} -> container.{entry['blob_number']} "
                f"({entry['folder_guid']}, {entry['size_bytes']} bytes)"
            )
    else:
        print(f"WGS user dir: {result['user_dir']}")  # type: ignore[index]
        if result["index_error"]:  # type: ignore[index]
            print(f"Index warning: {result['index_error']}")  # type: ignore[index]
        containers = result["containers"]  # type: ignore[index]
        print(f"Container folders: {len(containers)}")
        for c in containers:
            print(f"  - {c['folder']}: {len(c['manifests'])} manifest(s), {len(c['blob_files'])} blob file(s)")
    return 0


def _cmd_snapshot(args: argparse.Namespace) -> int:
    source = Path(args.source)
    backup_root = Path(args.out)
    try:
        snap_dir = create_snapshot(source, backup_root, label=args.label or "")
        errors = verify_snapshot(snap_dir)
    except BackupError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if errors:
        print(f"Snapshot verification failed: {'; '.join(errors)}", file=sys.stderr)
        return 1

    if args.json:
        _print_json({"snapshot_dir": str(snap_dir), "verified": True})
    else:
        print(f"Verified snapshot created: {snap_dir}")
    return 0


def _cmd_restore(args: argparse.Namespace) -> int:
    snap_dir = Path(args.snapshot)
    dest_dir = Path(args.destination)
    try:
        res = restore_snapshot(
            snap_dir,
            dest_dir,
            dry_run=args.dry_run,
            overwrite=args.overwrite,
        )
    except BackupError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        _print_json(
            {
                "snapshot_dir": str(res.snapshot_dir),
                "destination_dir": str(res.destination_dir),
                "restored_files": res.restored_files,
                "total_bytes": res.total_bytes,
                "dry_run": res.dry_run,
                "pre_restore_backup": str(res.pre_restore_backup) if res.pre_restore_backup else None,
            }
        )
    else:
        verb = "Dry-run validated" if res.dry_run else "Restored"
        print(f"{verb} {res.restored_files} file(s) ({res.total_bytes:,} bytes) -> {res.destination_dir}")
        if res.pre_restore_backup:
            print(f"Pre-restore backup saved to: {res.pre_restore_backup}")
    return 0


def _cmd_gui(args: argparse.Namespace) -> int:
    if getattr(args, "classic", False):
        from .gui import launch_gui

        return launch_gui()
    from .web_ui import run_desktop_app

    return run_desktop_app(port=args.port, open_browser=not args.no_browser)


def _cmd_pull(args: argparse.Namespace) -> int:
    """Authenticate via Microsoft Device Code and run a strictly read-only cloud save pull."""
    import hashlib
    import time
    from .xbox_client import (
        ConnectedStorageClient,
        XboxAuthClient,
        XboxClientError,
        XboxPoPSigner,
        XboxSession,
        auto_pull_saves,
        build_store_zip,
    )

    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    try:
        signer = XboxPoPSigner()
    except XboxClientError:
        signer = None

    auth = XboxAuthClient(signer=signer)
    session = XboxSession()
    try:
        prompt = auth.start_device_code()
        print(prompt.message, flush=True)
        interval = max(1, prompt.interval)
        while True:
            time.sleep(interval)
            status = auth.poll_device_code_once(prompt, session)
            if status == "authorized":
                break
            if status == "slow_down":
                interval += 5
        auth.exchange_for_xsts(session)

        client = ConnectedStorageClient(
            session,
            contract_version=args.contract_version,
            pfn=args.pfn or None,
            signer=signer,
        )
        saved_entries: list[tuple[str, bytes]] = []
        manifest_files: list[dict[str, object]] = []

        def _save_cb(xuid: str, scid: str, method: str, subpath: str, payload: bytes, src_status: int | None) -> dict[str, object]:
            idx = len(saved_entries) + 1
            safe_sub = "root_listing.bin" if not subpath else "".join(c if c.isalnum() or c in "._-" else "_" for c in subpath)
            ext = ".meta" if method in ("AUTO_LIST", "AUTO_MAP") else ""
            arc_name = f"{scid}/{idx:03d}_{safe_sub}{ext}"
            saved_entries.append((arc_name, payload))
            sha = hashlib.sha256(payload).hexdigest()
            entry = {
                "id": f"cli-{idx:03d}",
                "archivePath": arc_name,
                "xuid": xuid,
                "scid": scid,
                "method": method,
                "subpath": subpath or "(root)",
                "sizeBytes": len(payload),
                "sha256": sha,
                "sourceStatus": src_status,
            }
            manifest_files.append(entry)
            return entry

        targets: list[tuple[str, str, str]] = []
        if args.scid:
            targets.append((args.scid, args.scid, args.pfn or ""))
        else:
            titles = auth.fetch_title_history(session)
            for t in titles:
                if t.scid:
                    targets.append((t.name, t.scid, t.pfn or ""))
                    if len(targets) >= args.max_titles:
                        break

        if not targets:
            print("No titles with valid SCIDs found to pull.", file=sys.stderr)
            return 1

        reports: list[dict[str, object]] = []
        for name, scid, pfn in targets:
            client.pfn = pfn or None
            rep = auto_pull_saves(client, scid, xuid=session.xuid, pfn=pfn, save_callback=_save_cb)
            reports.append({"name": name, "scid": scid, "report": rep})
            if not args.json:
                print(f"[{name}] {rep['summaryMessage']}")

        zip_path: Path | None = None
        if saved_entries:
            manifest = {"fileCount": len(manifest_files), "files": manifest_files}
            saved_entries.insert(0, ("manifest.json", json.dumps(manifest, indent=2).encode("utf-8")))
            zip_path = out_dir / f"xbox-saves-{int(time.time())}.zip"
            zip_path.write_bytes(build_store_zip(saved_entries))
            if not args.json:
                print(f"Saved ZIP bundle: {zip_path}")

        if args.json:
            _print_json({"reports": reports, "zip_path": str(zip_path) if zip_path else None})
        return 0
    except XboxClientError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="save-bridge-x",
        description="Inspect and back up Windows Xbox WGS saves and interact with Connected Storage REST APIs.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Scan for local SystemAppData\\wgs save directories.")
    p_scan.add_argument("--root", help="Custom Packages root path (defaults to %%LOCALAPPDATA%%\\Packages).")
    p_scan.add_argument("--json", action="store_true", help="Output JSON.")
    p_scan.set_defaults(func=_cmd_scan)

    p_inspect = sub.add_parser("inspect", help="Inspect a containers.index file or WGS user directory.")
    p_inspect.add_argument("path", help="Path to containers.index or a WGS user directory.")
    p_inspect.add_argument("--json", action="store_true", help="Output JSON.")
    p_inspect.set_defaults(func=_cmd_inspect)

    p_snap = sub.add_parser("snapshot", help="Create a verified timestamped SHA-256 backup snapshot.")
    p_snap.add_argument("source", help="Source save directory to back up.")
    p_snap.add_argument("--out", default="./backups", help="Directory where snapshots will be created.")
    p_snap.add_argument("--label", default="", help="Optional snapshot label prefix.")
    p_snap.add_argument("--json", action="store_true", help="Output JSON.")
    p_snap.set_defaults(func=_cmd_snapshot)

    p_restore = sub.add_parser("restore", help="Verify and restore a snapshot to a destination directory.")
    p_restore.add_argument("snapshot", help="Path to the snapshot directory containing manifest.json.")
    p_restore.add_argument("destination", help="Destination directory to restore into.")
    p_restore.add_argument("--dry-run", action="store_true", help="Verify without writing files.")
    p_restore.add_argument("--overwrite", action="store_true", help="Allow overwriting a non-empty destination.")
    p_restore.add_argument("--json", action="store_true", help="Output JSON.")
    p_restore.set_defaults(func=_cmd_restore)

    p_gui = sub.add_parser(
        "gui",
        help="Launch the desktop workbench window (Edge/Chrome app mode matching the web UI).",
    )
    p_gui.add_argument("--port", type=int, default=0, help="Localhost port (default: auto-select free port).")
    p_gui.add_argument("--no-browser", action="store_true", help="Start the local server without opening a window.")
    p_gui.add_argument("--classic", action="store_true", help="Launch the legacy Tkinter interface instead.")
    p_gui.set_defaults(func=_cmd_gui)

    p_pull = sub.add_parser(
        "pull",
        help="Sign in via Device Code and run a read-only auto-pull into a ZIP bundle.",
    )
    p_pull.add_argument("--scid", help="Specific SCID GUID to pull (omit to sweep recent Title Hub titles).")
    p_pull.add_argument("--pfn", default="", help="Optional Package Family Name (x-xbl-pfn).")
    p_pull.add_argument("--contract-version", default="107", help="x-xbl-contract-version header (default: 107).")
    p_pull.add_argument("--max-titles", type=int, default=10, help="Max titles to sweep when --scid is omitted.")
    p_pull.add_argument("--out", default="./backups", help="Directory where the pulled ZIP bundle is written.")
    p_pull.add_argument("--json", action="store_true", help="Output JSON.")
    p_pull.set_defaults(func=_cmd_pull)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))
