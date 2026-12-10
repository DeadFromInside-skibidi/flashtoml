"""
flashtoml.__main__ — Command-Line Interface
===========================================
    flashtoml build firmware.toml        compile partitions into .bin/.uf2/.hex/.dfu
    flashtoml inspect image.uf2          inspect UF2 / HEX / DFU / LittleFS image
    flashtoml verify image.uf2           verify magic, checksums & CRCs (exit 1 on error)
    flashtoml families                   list built-in Microsoft UF2 family IDs
    flashtoml init DIR                   scaffold a starter firmware.toml project
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import List

from . import __version__
from .builder import build_firmware
from .formats import FAMILIES, decode_ihex, decode_uf2, verify_dfu_suffix
from .littlefs import read_littlefs_image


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


def _cmd_build(args: argparse.Namespace) -> int:
    res = build_firmware(args.manifest)
    print(f"✓ Built {len(res.partitions)} partition(s) (SHA-256: {res.sha256[:16]}…)")
    for p in res.partitions:
        print(f"  0x{res.flash_base + p.offset:08X}..0x{res.flash_base + p.offset + p.size:08X}  {p.name:<16} [{p.kind}] {len(p.payload):,} B")
    for fmt, path in res.outputs.items():
        print(f"  → {fmt:<8} {path}")
    return 0


def _inspect_or_verify(path: str, verify_only: bool) -> int:
    ext = os.path.splitext(path)[1].lower()
    if ext == ".hex":
        with open(path, "r", encoding="utf-8") as fh:
            text = fh.read()
        segs, ep = decode_ihex(text)
        if not verify_only:
            print(f"Intel HEX: {len(segs)} segment(s), entry={f'0x{ep:08X}' if ep is not None else 'none'}")
            for a, d in segs:
                print(f"  0x{a:08X} ({len(d):,} B)")
        else:
            print(f"✓ valid Intel HEX ({len(segs)} segment(s))")
        return 0
    with open(path, "rb") as fh:
        raw = fh.read()
    if ext == ".uf2":
        blocks, fam = decode_uf2(raw)
        if not verify_only:
            fam_str = f"0x{fam:08X}" if fam is not None else "none"
            print(f"UF2: {len(blocks)} blocks, family={fam_str}")
            if blocks:
                print(f"  range: 0x{blocks[0][0]:08X}..0x{blocks[-1][0] + len(blocks[-1][1]):08X}")
        else:
            print(f"✓ valid UF2 ({len(blocks)} blocks)")
        return 0
    if ext == ".dfu":
        probs = verify_dfu_suffix(raw)
        if probs:
            for p in probs:
                print(f"✗ {p}", file=sys.stderr)
            return 1
        print(f"✓ valid USB DFU 1.1 image ({len(raw):,} B)")
        return 0
    # Try LittleFS
    info = read_littlefs_image(raw)
    if not verify_only:
        print(f"LittleFS v{info.superblock.version >> 16}.{info.superblock.version & 0xFFFF}: "
              f"{info.superblock.block_count}x{info.superblock.block_size} B")
        for f, data in sorted(info.files.items()):
            print(f"  {f:<32} {len(data):>8,} B")
    else:
        print(f"✓ valid LittleFS v2 image ({len(info.files)} file(s))")
    return 0


def main(argv: List[str] | None = None) -> None:
    _utf8_console()
    parser = argparse.ArgumentParser(prog="flashtoml", description="Declarative embedded firmware partition, UF2 & LittleFS compiler")
    parser.add_argument("--version", action="version", version=f"flashtoml {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    pb = sub.add_parser("build", help="compile a firmware.toml manifest")
    pb.add_argument("manifest")

    pi = sub.add_parser("inspect", help="inspect a .uf2, .hex, .dfu, or LittleFS image")
    pi.add_argument("image")

    pv = sub.add_parser("verify", help="verify checksums & format integrity of an image")
    pv.add_argument("image")

    sub.add_parser("families", help="list built-in UF2 family IDs")

    pinit = sub.add_parser("init", help="create a starter firmware.toml in DIR")
    pinit.add_argument("dir")

    args = parser.parse_args(argv)
    try:
        if args.cmd == "build":
            sys.exit(_cmd_build(args))
        elif args.cmd == "inspect":
            sys.exit(_inspect_or_verify(args.image, False))
        elif args.cmd == "verify":
            sys.exit(_inspect_or_verify(args.image, True))
        elif args.cmd == "families":
            for k, v in sorted(FAMILIES.items()):
                print(f"  {k:<16} 0x{v:08X}")
            sys.exit(0)
        elif args.cmd == "init":
            os.makedirs(args.dir, exist_ok=True)
            mp = os.path.join(args.dir, "firmware.toml")
            if os.path.exists(mp):
                print(f"✗ {mp} already exists", file=sys.stderr)
                sys.exit(1)
            with open(mp, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(_STARTER_TOML)
            print(f"✓ Created {mp}")
            sys.exit(0)
    except (OSError, ValueError) as exc:
        print(f"✗ {exc}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
