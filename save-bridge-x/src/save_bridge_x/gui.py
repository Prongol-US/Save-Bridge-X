"""Optional Tkinter desktop interface mirroring the save-bridge-x workflow.

Runs all filesystem scans, snapshot I/O, and network calls on background worker threads
so the UI never freezes. Falls back gracefully if ``tkinter`` or a graphical display is unavailable.
"""

from __future__ import annotations

from collections.abc import Callable
import json
import os
from pathlib import Path
import queue
import sys
import threading
import time
from typing import Any

from .backup import create_snapshot, restore_snapshot, verify_snapshot
from .wgs_parser import default_packages_root, inspect_wgs_user_dir, scan_wgs_packages
from .xbox_client import (
    ConnectedStorageClient,
    DeviceCodePrompt,
    XboxAuthClient,
    XboxClientError,
    XboxPoPSigner,
    XboxSession,
)


def launch_gui() -> int:
    """Launch the desktop GUI, or exit gracefully with guidance if unavailable."""
    try:
        import tkinter as tk
        from tkinter import filedialog, messagebox, ttk
    except ImportError:
        print(
            "GUI unavailable: tkinter is not installed in this Python build. "
            "Use the CLI subcommands (`scan`, `inspect`, `snapshot`, `restore`) instead.",
            file=sys.stderr,
        )
        return 1

    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"GUI unavailable (no display detected): {exc}. Use the CLI subcommands instead.", file=sys.stderr)
        return 1

    root.title("save-bridge-x")
    root.geometry("980x680")
    root.minsize(780, 520)

    work_queue: queue.Queue[tuple[Callable[[Any], None], Any, Exception | None]] = queue.Queue()
    session = XboxSession()
    active_prompt: list[DeviceCodePrompt | None] = [None]

    def run_async(
        fn: Callable[[], Any],
        on_done: Callable[[Any], None],
        on_error: Callable[[Exception], None] | None = None,
    ) -> None:
        def worker() -> None:
            try:
                result = fn()
                work_queue.put((on_done, result, None))
            except Exception as exc:  # noqa: BLE001 - forwarded cleanly to UI thread
                if on_error is not None:
                    work_queue.put((on_error, exc, exc))
                else:
                    work_queue.put((lambda err: messagebox.showerror("Error", str(err)), exc, exc))

        threading.Thread(target=worker, daemon=True).start()

    def poll_queue() -> None:
        while True:
            try:
                cb, payload, _ = work_queue.get_nowait()
                cb(payload)
            except queue.Empty:
                break
        root.after(100, poll_queue)

    notebook = ttk.Notebook(root)
    notebook.pack(fill="both", expand=True, padx=10, pady=10)

    # --- Tab 1: Local WGS & Backups ---
    tab_wgs = ttk.Frame(notebook, padding=10)
    notebook.add(tab_wgs, text="Local WGS & Backups")

    root_var = tk.StringVar(value=str(default_packages_root()))
    backup_var = tk.StringVar(value=str(Path("./backups").resolve()))

    top_row = ttk.Frame(tab_wgs)
    top_row.pack(fill="x", pady=(0, 8))
    ttk.Label(top_row, text="Packages Root:").pack(side="left")
    ttk.Entry(top_row, textvariable=root_var).pack(side="left", fill="x", expand=True, padx=6)

    wgs_output = tk.Text(tab_wgs, wrap="none", font=("TkFixedFont", 9))
    wgs_output.pack(fill="both", expand=True, pady=(8, 0))

    discovered_dirs: list[Path] = []
    pkg_combo_var = tk.StringVar()
    pkg_combo = ttk.Combobox(tab_wgs, textvariable=pkg_combo_var, state="readonly")

    def set_text(widget: tk.Text, content: str) -> None:
        widget.delete("1.0", "end")
        widget.insert("1.0", content)

    def do_scan() -> None:
        target = Path(root_var.get())
        set_text(wgs_output, f"Scanning {target}...\n")
        run_async(
            lambda: scan_wgs_packages(target),
            lambda pkgs: (
                discovered_dirs.clear(),
                discovered_dirs.extend(p.wgs_dir for p in pkgs),
                pkg_combo.configure(values=[str(p.wgs_dir) for p in pkgs]),
                pkg_combo.set(str(pkgs[0].wgs_dir)) if pkgs else pkg_combo.set(""),
                set_text(
                    wgs_output,
                    json.dumps([p.to_dict() for p in pkgs], indent=2)
                    if pkgs
                    else "No SystemAppData\\wgs directories found.",
                ),
            ),
        )

    def do_browse_root() -> None:
        chosen = filedialog.askdirectory(initialdir=root_var.get())
        if chosen:
            root_var.set(chosen)

    def do_snapshot() -> None:
        selected = pkg_combo_var.get().strip()
        if not selected:
            messagebox.showinfo("Snapshot", "Scan and select a WGS folder first.")
            return
        src = Path(selected)
        out = Path(backup_var.get())
        run_async(
            lambda: (snap := create_snapshot(src, out, label=src.parent.parent.name), verify_snapshot(snap)),
            lambda res: set_text(
                wgs_output,
                f"Snapshot: {res[0]}\nIntegrity check errors: {res[1] or 'None (verified)'}",
            ),
        )

    def do_restore() -> None:
        snap = filedialog.askdirectory(title="Select snapshot directory (with manifest.json)")
        if not snap:
            return
        dest = filedialog.askdirectory(title="Select restore destination directory")
        if not dest:
            return
        overwrite = messagebox.askyesno(
            "Confirm Restore",
            f"Restore snapshot into:\n{dest}\n\nAllow overwriting existing files (creates a pre-restore backup first)?",
        )
        run_async(
            lambda: restore_snapshot(Path(snap), Path(dest), overwrite=overwrite),
            lambda res: set_text(
                wgs_output,
                f"Restored {res.restored_files} file(s) ({res.total_bytes:,} bytes) -> {res.destination_dir}\n"
                f"Pre-restore backup: {res.pre_restore_backup or 'None needed'}",
            ),
        )

    def do_inspect() -> None:
        selected = pkg_combo_var.get().strip()
        if not selected:
            messagebox.showinfo("Inspect", "Scan and select a WGS folder first.")
            return
        wgs_path = Path(selected)
        user_dirs = [d for d in wgs_path.iterdir() if d.is_dir() and d.name.lower() != "t"] if wgs_path.is_dir() else []
        if not user_dirs:
            set_text(wgs_output, "No user subfolder found inside selected WGS directory.")
            return
        run_async(
            lambda: inspect_wgs_user_dir(user_dirs[0]),
            lambda data: set_text(wgs_output, json.dumps(data, indent=2)),
        )

    ttk.Button(top_row, text="Browse", command=do_browse_root).pack(side="left", padx=2)
    ttk.Button(top_row, text="Scan", command=do_scan).pack(side="left", padx=2)

    mid_row = ttk.Frame(tab_wgs)
    mid_row.pack(fill="x", pady=4)
    ttk.Label(mid_row, text="Selected WGS:").pack(side="left")
    pkg_combo.pack(in_=mid_row, side="left", fill="x", expand=True, padx=6)
    ttk.Button(mid_row, text="Inspect", command=do_inspect).pack(side="left", padx=2)
    ttk.Button(mid_row, text="Snapshot", command=do_snapshot).pack(side="left", padx=2)
    ttk.Button(mid_row, text="Restore...", command=do_restore).pack(side="left", padx=2)

    # --- Tab 2: Session & Auth ---
    tab_auth = ttk.Frame(notebook, padding=10)
    notebook.add(tab_auth, text="Session & Auth")

    client_id_status = "Configured via environment" if (
        os.environ.get("SAVE_BRIDGE_X_CLIENT_ID") or os.environ.get("XBOX_OAUTH_CLIENT_ID")
    ) else "Not configured (set SAVE_BRIDGE_X_CLIENT_ID)"
    ttk.Label(tab_auth, text=f"OAuth Client ID status: {client_id_status}").pack(anchor="w")

    rp_var = tk.StringVar(value="http://xboxlive.com")
    rp_row = ttk.Frame(tab_auth)
    rp_row.pack(fill="x", pady=8)
    ttk.Label(rp_row, text="Relying Party:").pack(side="left")
    ttk.Combobox(
        rp_row,
        textvariable=rp_var,
        state="readonly",
        values=["http://xboxlive.com", "https://xboxlive.com", "http://titlestorage.xboxlive.com"],
        width=36,
    ).pack(side="left", padx=6)

    auth_output = tk.Text(tab_auth, wrap="word", font=("TkFixedFont", 9), height=18)
    auth_output.pack(fill="both", expand=True, pady=(8, 0))
    set_text(auth_output, json.dumps(session.safe_summary(), indent=2))

    def _make_auth_client() -> XboxAuthClient:
        signer = None
        try:
            signer = XboxPoPSigner()
        except XboxClientError:
            pass
        return XboxAuthClient(signer=signer)

    def do_device_code() -> None:
        auth_client = _make_auth_client()

        def flow() -> dict[str, object]:
            prompt = auth_client.start_device_code()
            active_prompt[0] = prompt
            work_queue.put((lambda msg: set_text(auth_output, msg), prompt.message + "\nWaiting for browser approval...", None))
            for _ in range(60):
                time.sleep(max(prompt.interval, 3))
                status = auth_client.poll_device_code_once(prompt, session)
                if status == "authorized":
                    auth_client.exchange_for_xsts(session, relying_party=rp_var.get())
                    return session.safe_summary()
            raise XboxClientError("Device code authorization timed out.")

        run_async(flow, lambda summary: set_text(auth_output, json.dumps(summary, indent=2)))

    ttk.Button(rp_row, text="Sign In via Device Code", command=do_device_code).pack(side="left", padx=4)

    # --- Tab 3: Connected Storage Explorer ---
    tab_cs = ttk.Frame(notebook, padding=10)
    notebook.add(tab_cs, text="Connected Storage Explorer")

    scid_var = tk.StringVar(value="00000000-0000-0000-0000-000000000000")
    pfn_var = tk.StringVar()
    subpath_var = tk.StringVar()
    contract_var = tk.StringVar(value="107")
    method_var = tk.StringVar(value="GET")
    confirm_var = tk.BooleanVar(value=False)

    form = ttk.Frame(tab_cs)
    form.pack(fill="x", pady=(0, 8))
    for row_idx, (label, var) in enumerate(
        [("SCID:", scid_var), ("PFN (optional):", pfn_var), ("Subpath:", subpath_var), ("Contract:", contract_var)]
    ):
        ttk.Label(form, text=label).grid(row=row_idx, column=0, sticky="w", pady=2)
        ttk.Entry(form, textvariable=var).grid(row=row_idx, column=1, sticky="ew", padx=6, pady=2)
    form.columnconfigure(1, weight=1)

    ctrl = ttk.Frame(tab_cs)
    ctrl.pack(fill="x", pady=4)
    ttk.Combobox(ctrl, textvariable=method_var, state="readonly", values=["GET", "PUT", "DELETE"], width=8).pack(side="left")
    ttk.Checkbutton(ctrl, text="Confirm write/delete", variable=confirm_var).pack(side="left", padx=10)

    cs_output = tk.Text(tab_cs, wrap="none", font=("TkFixedFont", 9))
    cs_output.pack(fill="both", expand=True, pady=(8, 0))

    def do_cs_send() -> None:
        client = ConnectedStorageClient(
            session,
            contract_version=contract_var.get().strip() or "107",
            pfn=pfn_var.get().strip() or None,
        )
        run_async(
            lambda: client.request_storage(
                method_var.get(),
                scid_var.get().strip(),
                subpath_var.get().strip(),
                confirm_write=confirm_var.get(),
            ),
            lambda resp: set_text(
                cs_output,
                f"HTTP {resp.status} · {resp.diagnosis}\n"
                f"URL: {resp.url}\n"
                f"SHA-256: {resp.body_sha256}\n"
                f"ETag: {resp.etag or '-'}\n\n"
                f"Headers (redacted):\n{json.dumps(resp.request_headers_redacted, indent=2)}\n\n"
                f"Body:\n{resp.body[:8192].decode('utf-8', errors='replace')}",
            ),
        )

    ttk.Button(ctrl, text="Send Request", command=do_cs_send).pack(side="left", padx=4)

    root.after(100, poll_queue)
    root.mainloop()
    return 0
