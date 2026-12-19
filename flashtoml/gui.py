"""
flashtoml.gui — Windows-10-Style Tkinter Desktop UI
=====================================================
Provides a lightweight, pure-stdlib desktop GUI for compiling ``firmware.toml``
manifests, inspecting/verifying/extracting firmware artifacts, and converting
between ELF, BIN, Intel HEX, UF2, and USB DFU 1.1 images.
"""

from __future__ import annotations

import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from typing import Any, Callable, Optional, Tuple

from . import __version__
from .__main__ import _STARTER_TOML, _format_build_summary, _format_inspect_summary
from .builder import build_firmware, parse_size
from .formats import FAMILIES
from .inspector import convert_firmware, extract_target, inspect_target, verify_target


def _apply_win10_style(root: tk.Tk) -> None:
    style = ttk.Style(root)
    for theme in ("vista", "winnative", "clam"):
        if theme in style.theme_names():
            style.theme_use(theme)
            break
    root.configure(bg="#F0F0F0")
    style.configure("TFrame", background="#F0F0F0")
    style.configure("TLabel", background="#F0F0F0", font=("Segoe UI", 9))
    style.configure("Header.TLabel", background="#F0F0F0", font=("Segoe UI", 10, "bold"))
    style.configure("TButton", font=("Segoe UI", 9), padding=(10, 4))


class FlashTomlApp:
    """Tkinter desktop window for FlashTOML."""

    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title(f"FlashTOML {__version__} — Embedded Firmware Compiler")
        self.root.geometry("820x580")
        self.root.minsize(720, 480)
        _apply_win10_style(self.root)

        self._queue: queue.Queue[Tuple[str, bool, Any]] = queue.Queue()
        self._busy = False
        self._after_id: Optional[str] = None

        self.status_var = tk.StringVar(value="Ready.")
        self._build_ui()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._after_id = self.root.after(60, self._poll_queue)

    def _on_close(self) -> None:
        if self._after_id is not None:
            try:
                self.root.after_cancel(self._after_id)
            except tk.TclError:
                pass
            self._after_id = None
        self.root.destroy()

    @staticmethod
    def _make_log(parent: tk.Widget, height: int) -> tk.Text:
        frame = ttk.Frame(parent)
        frame.pack(fill=tk.BOTH, expand=True)
        box = tk.Text(frame, height=height, font=("Consolas", 9), wrap=tk.NONE)
        ysb = ttk.Scrollbar(frame, orient=tk.VERTICAL, command=box.yview)
        xsb = ttk.Scrollbar(frame, orient=tk.HORIZONTAL, command=box.xview)
        box.configure(yscrollcommand=ysb.set, xscrollcommand=xsb.set)
        box.grid(row=0, column=0, sticky="nsew")
        ysb.grid(row=0, column=1, sticky="ns")
        xsb.grid(row=1, column=0, sticky="ew")
        frame.rowconfigure(0, weight=1)
        frame.columnconfigure(0, weight=1)
        return box

    def _build_ui(self) -> None:
        nb = ttk.Notebook(self.root)
        nb.pack(fill=tk.BOTH, expand=True, padx=10, pady=(10, 4))

        self._build_tab_compile(nb)
        self._build_tab_inspect(nb)
        self._build_tab_convert(nb)

        bar = ttk.Frame(self.root)
        bar.pack(fill=tk.X, padx=10, pady=(0, 8))
        ttk.Label(bar, textvariable=self.status_var).pack(side=tk.LEFT)

    # ------------------------------------------------------------------
    # Tab 1: Build firmware.toml
    # ------------------------------------------------------------------
    def _build_tab_compile(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Build (firmware.toml)")

        row = ttk.Frame(tab)
        row.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(row, text="Manifest:").pack(side=tk.LEFT)
        self.manifest_var = tk.StringVar()
        ttk.Entry(row, textvariable=self.manifest_var).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Button(row, text="Browse…", command=self._pick_manifest).pack(side=tk.LEFT, padx=(0, 4))
        ttk.Button(row, text="Init Starter…", command=self._init_starter).pack(side=tk.LEFT)

        btns = ttk.Frame(tab)
        btns.pack(fill=tk.X, pady=(0, 8))
        ttk.Button(btns, text="Dry-Run Plan", command=lambda: self._run_build(True)).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(btns, text="Build Firmware", command=lambda: self._run_build(False)).pack(side=tk.LEFT)

        ttk.Label(tab, text="Partition Layout & Output:", style="Header.TLabel").pack(anchor=tk.W, pady=(0, 4))
        self.build_log = self._make_log(tab, 20)

    # ------------------------------------------------------------------
    # Tab 2: Inspect, Verify & Extract
    # ------------------------------------------------------------------
    def _build_tab_inspect(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Inspect & Verify")

        row = ttk.Frame(tab)
        row.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(row, text="Artifact:").pack(side=tk.LEFT)
        self.inspect_var = tk.StringVar()
        ttk.Entry(row, textvariable=self.inspect_var).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
        ttk.Button(row, text="Browse…", command=self._pick_artifact).pack(side=tk.LEFT)

        opts = ttk.Frame(tab)
        opts.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(opts, text="LittleFS Block Size (optional):").pack(side=tk.LEFT)
        self.bs_var = tk.StringVar()
        ttk.Entry(opts, textvariable=self.bs_var, width=10).pack(side=tk.LEFT, padx=(6, 12))
        ttk.Button(opts, text="Inspect", command=self._run_inspect).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(opts, text="Verify", command=self._run_verify).pack(side=tk.LEFT, padx=(0, 6))
        ttk.Button(opts, text="Extract To…", command=self._run_extract).pack(side=tk.LEFT)

        self.inspect_log = self._make_log(tab, 20)

    # ------------------------------------------------------------------
    # Tab 3: Convert
    # ------------------------------------------------------------------
    def _build_tab_convert(self, nb: ttk.Notebook) -> None:
        tab = ttk.Frame(nb, padding=10)
        nb.add(tab, text="Convert Image")

        grid = ttk.Frame(tab)
        grid.pack(fill=tk.X, pady=(0, 8))
        grid.columnconfigure(1, weight=1)

        ttk.Label(grid, text="Input (.elf/.bin/.hex/.uf2/.dfu):").grid(row=0, column=0, sticky=tk.W, pady=4)
        self.conv_in_var = tk.StringVar()
        ttk.Entry(grid, textvariable=self.conv_in_var).grid(row=0, column=1, sticky=tk.EW, padx=6)
        ttk.Button(grid, text="Browse…", command=self._pick_conv_in).grid(row=0, column=2)

        ttk.Label(grid, text="Output File:").grid(row=1, column=0, sticky=tk.W, pady=4)
        self.conv_out_var = tk.StringVar()
        ttk.Entry(grid, textvariable=self.conv_out_var).grid(row=1, column=1, sticky=tk.EW, padx=6)
        ttk.Button(grid, text="Save As…", command=self._pick_conv_out).grid(row=1, column=2)

        opts = ttk.Frame(tab)
        opts.pack(fill=tk.X, pady=(0, 8))

        ttk.Label(opts, text="Format:").pack(side=tk.LEFT)
        self.conv_fmt_var = tk.StringVar(value="uf2")
        ttk.Combobox(opts, textvariable=self.conv_fmt_var, values=["uf2", "hex", "bin", "dfu"], width=6, state="readonly").pack(
            side=tk.LEFT, padx=(4, 12)
        )

        ttk.Label(opts, text="Base Addr:").pack(side=tk.LEFT)
        self.conv_base_var = tk.StringVar(value="0x10000000")
        ttk.Entry(opts, textvariable=self.conv_base_var, width=12).pack(side=tk.LEFT, padx=(4, 12))

        ttk.Label(opts, text="UF2 Family:").pack(side=tk.LEFT)
        self.conv_fam_var = tk.StringVar(value="rp2040")
        ttk.Combobox(opts, textvariable=self.conv_fam_var, values=[""] + sorted(FAMILIES.keys()), width=14).pack(
            side=tk.LEFT, padx=(4, 12)
        )

        dfu_row = ttk.Frame(tab)
        dfu_row.pack(fill=tk.X, pady=(0, 8))
        ttk.Label(dfu_row, text="DFU VID:").pack(side=tk.LEFT)
        self.conv_vid_var = tk.StringVar(value="0xFFFF")
        ttk.Entry(dfu_row, textvariable=self.conv_vid_var, width=8).pack(side=tk.LEFT, padx=(4, 12))
        ttk.Label(dfu_row, text="DFU PID:").pack(side=tk.LEFT)
        self.conv_pid_var = tk.StringVar(value="0xFFFF")
        ttk.Entry(dfu_row, textvariable=self.conv_pid_var, width=8).pack(side=tk.LEFT, padx=(4, 12))
        ttk.Button(dfu_row, text="Convert", command=self._run_convert).pack(side=tk.LEFT)

        self.conv_log = self._make_log(tab, 16)

    # ------------------------------------------------------------------
    # Dialogs & Thread Plumbing (all Tk reads on main thread!)
    # ------------------------------------------------------------------
    def _pick_manifest(self) -> None:
        p = filedialog.askopenfilename(parent=self.root, title="Select firmware.toml", filetypes=[("TOML", "*.toml"), ("All", "*.*")])
        if p:
            self.manifest_var.set(p)

    def _init_starter(self) -> None:
        d = filedialog.askdirectory(parent=self.root, title="Select folder for starter firmware.toml")
        if not d:
            return
        mp = os.path.join(d, "firmware.toml")
        if os.path.exists(mp):
            messagebox.showerror("Already exists", f"{mp} already exists.", parent=self.root)
            return
        with open(mp, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(_STARTER_TOML)
        self.manifest_var.set(mp)
        self.status_var.set(f"Created {mp}")

    def _pick_artifact(self) -> None:
        p = filedialog.askopenfilename(
            parent=self.root,
            title="Select firmware artifact",
            filetypes=[
                ("Firmware files", "*.uf2 *.hex *.dfu *.elf *.bin *.lfs *.fat *.toml"),
                ("All", "*.*"),
            ],
        )
        if p:
            self.inspect_var.set(p)

    def _pick_conv_in(self) -> None:
        p = filedialog.askopenfilename(
            parent=self.root,
            title="Select input firmware",
            filetypes=[("Firmware files", "*.elf *.bin *.hex *.uf2 *.dfu"), ("All", "*.*")],
        )
        if p:
            self.conv_in_var.set(p)

    def _pick_conv_out(self) -> None:
        fmt = self.conv_fmt_var.get().strip() or "uf2"
        p = filedialog.asksaveasfilename(parent=self.root, title="Save converted image", defaultextension=f".{fmt}")
        if p:
            self.conv_out_var.set(p)

    def _start_worker(self, tag: str, fn: Callable[[], str]) -> None:
        if self._busy:
            messagebox.showinfo("Busy", "An operation is already running.", parent=self.root)
            return
        self._busy = True
        self.status_var.set("Working…")

        def worker() -> None:
            try:
                out = fn()
                self._queue.put((tag, True, out))
            except Exception as exc:  # noqa: BLE001
                self._queue.put((tag, False, str(exc)))

        threading.Thread(target=worker, daemon=True).start()

    def _poll_queue(self) -> None:
        try:
            while True:
                tag, ok, payload = self._queue.get_nowait()
                self._busy = False
                widget = {
                    "build": self.build_log,
                    "inspect": self.inspect_log,
                    "convert": self.conv_log,
                }.get(tag, self.build_log)
                widget.delete("1.0", tk.END)
                widget.insert("1.0", payload if ok else f"ERROR: {payload}")
                self.status_var.set("Done." if ok else f"Error: {payload}")
        except queue.Empty:
            pass
        self._after_id = self.root.after(60, self._poll_queue)

    def _run_build(self, dry_run: bool) -> None:
        manifest = self.manifest_var.get().strip()
        if not manifest:
            messagebox.showwarning("Missing manifest", "Select a firmware.toml file first.")
            return

        def task() -> str:
            res = build_firmware(manifest, dry_run=dry_run)
            return _format_build_summary(res.to_dict())

        self._start_worker("build", task)

    def _run_inspect(self) -> None:
        path = self.inspect_var.get().strip()
        if not path:
            messagebox.showwarning("Missing file", "Select an artifact to inspect.")
            return
        bs_raw = self.bs_var.get().strip()

        def task() -> str:
            bs = parse_size(bs_raw) if bs_raw else None
            return _format_inspect_summary(inspect_target(path, block_size=bs))

        self._start_worker("inspect", task)

    def _run_verify(self) -> None:
        path = self.inspect_var.get().strip()
        if not path:
            messagebox.showwarning("Missing file", "Select an artifact to verify.")
            return
        bs_raw = self.bs_var.get().strip()

        def task() -> str:
            bs = parse_size(bs_raw) if bs_raw else None
            r = verify_target(path, block_size=bs)
            lines = [f"{'✓ VALID' if r['ok'] else '✗ INVALID'} [{r['kind']}] {r['path']}"]
            for p in r["problems"]:
                lines.append(f"  - problem: {p}")
            for w in r["warnings"]:
                lines.append(f"  ! warning: {w}")
            if r["details"]:
                lines.append("")
                lines.append(_format_inspect_summary(r["details"]))
            return "\n".join(lines)

        self._start_worker("inspect", task)

    def _run_extract(self) -> None:
        path = self.inspect_var.get().strip()
        if not path:
            messagebox.showwarning("Missing file", "Select an artifact to extract.")
            return
        out_dir = filedialog.askdirectory(title="Extract contents into folder")
        if not out_dir:
            return
        bs_raw = self.bs_var.get().strip()

        def task() -> str:
            bs = parse_size(bs_raw) if bs_raw else None
            res = extract_target(path, out_dir, block_size=bs)
            lines = [f"✓ Extracted {len(res['files'])} file(s) ({res['kind']}) to {res['output_dir']}:"]
            for f in res["files"]:
                lines.append(f"  → {f}")
            return "\n".join(lines)

        self._start_worker("inspect", task)

    def _run_convert(self) -> None:
        in_p = self.conv_in_var.get().strip()
        out_p = self.conv_out_var.get().strip()
        if not in_p or not out_p:
            messagebox.showwarning("Missing paths", "Select both an input file and an output path.")
            return
        fmt = self.conv_fmt_var.get().strip() or None
        base_str = self.conv_base_var.get().strip() or "0"
        fam_str = self.conv_fam_var.get().strip() or None
        vid_str = self.conv_vid_var.get().strip() or "0xFFFF"
        pid_str = self.conv_pid_var.get().strip() or "0xFFFF"

        def task() -> str:
            res = convert_firmware(
                in_p,
                out_p,
                target_format=fmt,
                base_addr=parse_size(base_str),
                family=fam_str,
                vid=parse_size(vid_str),
                pid=parse_size(pid_str),
            )
            return (
                f"✓ Converted {res['input_kind']} → {res['output_format'].upper()}\n"
                f"  Input : {res['input']}\n"
                f"  Output: {res['output']} ({res['output_size']:,} B)\n"
                f"  Segments: {res['segments']}"
                + (f"\n  UF2 Family: 0x{res['family_id']:08X}" if res["family_id"] is not None else "")
            )

        self._start_worker("convert", task)


def launch_gui() -> None:
    root = tk.Tk()
    FlashTomlApp(root)
    root.mainloop()
