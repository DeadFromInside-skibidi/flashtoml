"""
flashtoml.__main__ — Command-Line Interface
===========================================
    flashtoml build firmware.toml        compile partitions into .bin/.uf2/.hex/.dfu
    flashtoml inspect image.uf2          auto-detect & inspect ELF/UF2/HEX/DFU/LittleFS/FAT/FCFG/TOML
    flashtoml verify image.uf2 ...       verify magic, checksums & CRCs (exit 1 on error)
    flashtoml extract image.lfs -o dir   extract files or flat binary payloads
    flashtoml convert app.elf -o app.uf2 convert between ELF, BIN, HEX, UF2, and DFU
    flashtoml families                   list built-in Microsoft UF2 family IDs
    flashtoml init DIR                   scaffold a starter firmware.toml project
    flashtoml gui                        open the Windows-10-style Tkinter desktop GUI
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List

from . import __version__
from .builder import build_firmware, parse_size
from .formats import FAMILIES
from .inspector import convert_firmware, extract_target, inspect_target, verify_target


def _utf8_console() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        except (AttributeError, ValueError):
            pass


_STARTER_TOML = """name = "MyBoard"

[flash]
base       = "0x10000000"
size       = "2MiB"
erase_size = 4096

[uf2]
family = "rp2040"

[output]
dir     = "output"
formats = ["bin", "uf2", "hex", "dfu"]

[[partitions]]
name   = "config"
type   = "kv"
offset = "0x00000000"
size   = "4KiB"
[partitions.entries]
board_rev = 1
device    = "myboard"

[[partitions]]
name   = "lfs_data"
type   = "littlefs"
offset = "0x00001000"
size   = "64KiB"
[partitions.files]
"hello.txt" = "Hello from FlashTOML!\\n"
"""


def _format_build_summary(res_dict: Dict[str, Any]) -> str:
    lines: List[str] = []
    mode = "Dry-run plan" if res_dict["dry_run"] else "Built"
    parts = res_dict["partitions"]
    used = res_dict["used_bytes"]
    total = res_dict["flash_size"]
    pct = (used / total * 100.0) if total else 0.0
    lines.append(
        f"✓ {mode}: {len(parts)} partition(s), {used:,}/{total:,} B ({pct:.1f}%), "
        f"SHA-256: {res_dict['sha256'][:16]}…"
    )
    for p in parts:
        lines.append(
            f"  0x{p['addr']:08X}..0x{p['end_addr']:08X}  {p['name']:<16} "
            f"[{p['kind']}] payload={p['payload_size']:,} B / slot={p['size']:,} B"
        )
    for w in res_dict.get("warnings", []):
        lines.append(f"  ! warning: {w}")
    prefix = "  (planned)" if res_dict["dry_run"] else "  →"
    for fmt, path in res_dict["outputs"].items():
        lines.append(f"{prefix} {fmt:<8} {path}")
    return "\n".join(lines)


def _format_inspect_summary(info: Dict[str, Any]) -> str:
    kind = info["kind"]
    lines: List[str] = []
    if kind == "elf":
        ep = info["entry_point"]
        lines.append(
            f"{info['class']} ({info['endian']}-endian, {info['machine']}): "
            f"{len(info['segments'])} PT_LOAD segment(s), {info['total_filesz']:,} B, entry=0x{ep:08X}"
        )
        for seg in info["segments"]:
            lines.append(
                f"  paddr=0x{seg['paddr']:08X} vaddr=0x{seg['vaddr']:08X} "
                f"filesz={seg['filesz']:,} memsz={seg['memsz']:,} [{seg['flags']}]"
            )
    elif kind == "uf2":
        fam = info.get("family_id")
        fname = info.get("family_name")
        fam_str = f"0x{fam:08X} ({fname})" if fam is not None and fname else (f"0x{fam:08X}" if fam is not None else "none")
        lines.append(f"UF2: {info['block_count']} block(s), {info['payload_bytes']:,} payload B, family={fam_str}")
        for seg in info["segments"]:
            lines.append(f"  0x{seg['addr']:08X}..0x{seg['end_addr']:08X} ({seg['size']:,} B)")
    elif kind == "ihex":
        ep = info.get("entry_point")
        ep_str = f"0x{ep:08X}" if ep is not None else "none"
        lines.append(f"Intel HEX: {len(info['segments'])} segment(s), {info['payload_bytes']:,} B, entry={ep_str}")
        for seg in info["segments"]:
            lines.append(f"  0x{seg['addr']:08X}..0x{seg['end_addr']:08X} ({seg['size']:,} B)")
    elif kind == "dfu":
        lines.append(
            f"USB DFU {info['bcd_dfu'] >> 8}.{info['bcd_dfu'] & 0xFF:02X}: "
            f"VID=0x{info['vid']:04X} PID=0x{info['pid']:04X} bcdDevice=0x{info['bcd_device']:04X} "
            f"payload={info['payload_size']:,} B CRC=0x{info['crc32']:08X}"
        )
    elif kind == "littlefs":
        lines.append(
            f"LittleFS v{info['version']}: {info['block_count']}x{info['block_size']} B "
            f"({len(info['files'])} file(s), {len(info['dirs'])} dir(s))"
        )
        for fpath, sz in sorted(info["files"].items()):
            lines.append(f"  {fpath:<36} {sz:>8,} B")
    elif kind in ("fat12", "fat16"):
        lines.append(
            f"FAT{info['fat_bits']} (label={info['label']!r}): {info['cluster_count']}x{info['cluster_size']} B "
            f"({info['free_clusters']} free, {len(info['files'])} file(s))"
        )
        for fpath, sz in sorted(info["files"].items()):
            lines.append(f"  {fpath:<36} {sz:>8,} B")
        for p in info.get("problems", []):
            lines.append(f"  ! problem: {p}")
    elif kind == "fcfg":
        lines.append(f"FCFG KV blob (magic={info['magic']!r}, {len(info['entries'])} entries):")
        for k, v in info["entries"].items():
            lines.append(f"  {k} = {v!r}")
    elif kind == "toml":
        lines.append(_format_build_summary(info))
    else:
        lines.append(f"{kind}: {info.get('path', '')}")
    return "\n".join(lines)


def _cmd_build(args: argparse.Namespace) -> int:
    res = build_firmware(args.manifest, dry_run=args.dry_run)
    d = res.to_dict()
    if args.json:
        print(json.dumps(d, indent=2))
    else:
        print(_format_build_summary(d))
    return 0


def _cmd_inspect(args: argparse.Namespace) -> int:
    info = inspect_target(args.image, block_size=args.block_size)
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(_format_inspect_summary(info))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    results = [verify_target(p, block_size=args.block_size) for p in args.images]
    all_ok = all(r["ok"] for r in results)
    if args.json:
        payload: Any = results[0] if len(results) == 1 else {"ok": all_ok, "results": results}
        print(json.dumps(payload, indent=2))
    else:
        for r in results:
            if r["ok"]:
                print(f"✓ valid {r['kind'].upper()} ({r['path']})")
                for w in r["warnings"]:
                    print(f"  ! warning: {w}")
            else:
                print(f"✗ invalid {r['kind']} ({r['path']})", file=sys.stderr)
                for p in r["problems"]:
                    print(f"  - {p}", file=sys.stderr)
    return 0 if all_ok else 1


def _cmd_extract(args: argparse.Namespace) -> int:
    res = extract_target(args.image, args.output, block_size=args.block_size)
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        print(f"✓ Extracted {len(res['files'])} file(s) from {res['kind']} into {res['output_dir']}")
        for f in res["files"]:
            print(f"  → {f}")
    return 0


def _cmd_convert(args: argparse.Namespace) -> int:
    base_addr = parse_size(args.base_addr) if args.base_addr is not None else 0
    vid = parse_size(args.vid)
    pid = parse_size(args.pid)
    res = convert_firmware(
        args.input,
        args.output,
        target_format=args.format,
        base_addr=base_addr,
        family=args.family,
        payload_size=args.payload_size,
        vid=vid,
        pid=pid,
    )
    if args.json:
        print(json.dumps(res, indent=2))
    else:
        fam_str = f", family=0x{res['family_id']:08X}" if res["family_id"] is not None else ""
        print(
            f"✓ Converted {res['input_kind']} → {res['output_format'].upper()} "
            f"({res['output_size']:,} B{fam_str}): {res['output']}"
        )
    return 0


def main(argv: List[str] | None = None) -> int:
    _utf8_console()
    parser = argparse.ArgumentParser(
        prog="flashtoml",
        description="Declarative embedded firmware partition, ELF, UF2, HEX, DFU, FAT12 & LittleFS v2 compiler",
    )
    parser.add_argument("--version", action="version", version=f"flashtoml {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    pb = sub.add_parser("build", help="compile a firmware.toml manifest")
    pb.add_argument("manifest")
    pb.add_argument("--dry-run", action="store_true", help="validate layout and build in memory without writing files")
    pb.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pi = sub.add_parser("inspect", help="inspect an ELF, UF2, HEX, DFU, LittleFS, FAT, FCFG, or TOML file")
    pi.add_argument("image")
    pi.add_argument("--block-size", type=int, default=None, help="override LittleFS block size")
    pi.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pv = sub.add_parser("verify", help="verify magic, checksums & format integrity of one or more targets")
    pv.add_argument("images", nargs="+", metavar="IMAGE")
    pv.add_argument("--block-size", type=int, default=None, help="override LittleFS block size")
    pv.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pe = sub.add_parser("extract", help="extract files from LittleFS/FAT or binary payload from DFU/UF2/HEX/ELF")
    pe.add_argument("image")
    pe.add_argument("-o", "--output", required=True, help="output directory")
    pe.add_argument("--block-size", type=int, default=None, help="override LittleFS block size")
    pe.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pc = sub.add_parser("convert", help="convert between .elf, .bin, .hex, .uf2, and .dfu")
    pc.add_argument("input")
    pc.add_argument("-o", "--output", required=True, help="destination file path")
    pc.add_argument("--format", choices=["bin", "uf2", "hex", "dfu"], default=None, help="override output format")
    pc.add_argument("--base-addr", default=None, help="base flash address for raw .bin/.dfu inputs (default 0)")
    pc.add_argument("--family", default=None, help="UF2 family name or 0x... hex ID")
    pc.add_argument("--payload-size", type=int, default=256, help="UF2 payload bytes per 512B block (1..476)")
    pc.add_argument("--vid", default="0xFFFF", help="DFU USB vendor ID")
    pc.add_argument("--pid", default="0xFFFF", help="DFU USB product ID")
    pc.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pf = sub.add_parser("families", help="list built-in Microsoft UF2 family IDs")
    pf.add_argument("--json", action="store_true", help="output machine-readable JSON")

    pinit = sub.add_parser("init", help="create a starter firmware.toml in DIR")
    pinit.add_argument("dir")
    pinit.add_argument("--json", action="store_true", help="output machine-readable JSON")

    sub.add_parser("gui", help="launch the FlashTOML Tkinter desktop GUI")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "build":
            return _cmd_build(args)
        if args.cmd == "inspect":
            return _cmd_inspect(args)
        if args.cmd == "verify":
            return _cmd_verify(args)
        if args.cmd == "extract":
            return _cmd_extract(args)
        if args.cmd == "convert":
            return _cmd_convert(args)
        if args.cmd == "families":
            if args.json:
                print(json.dumps({k: f"0x{v:08X}" for k, v in sorted(FAMILIES.items())}, indent=2))
            else:
                for k, v in sorted(FAMILIES.items()):
                    print(f"  {k:<16} 0x{v:08X}")
            return 0
        if args.cmd == "init":
            os.makedirs(args.dir, exist_ok=True)
            mp = os.path.join(args.dir, "firmware.toml")
            if os.path.exists(mp):
                raise FileExistsError(f"{mp} already exists")
            with open(mp, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(_STARTER_TOML)
            if args.json:
                print(json.dumps({"created": os.path.abspath(mp)}, indent=2))
            else:
                print(f"✓ Created {mp}")
            return 0
        if args.cmd == "gui":
            from .gui import launch_gui

            launch_gui()
            return 0
        return 1
    except KeyboardInterrupt:
        print("✗ Interrupted", file=sys.stderr)
        return 130
    except (OSError, ValueError) as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
