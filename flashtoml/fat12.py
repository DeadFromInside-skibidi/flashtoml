"""
flashtoml.fat12 — Minimal FAT12/FAT16 Flash Partition Builder
=============================================================
Builds small FAT12/FAT16 images (64 KiB – 32 MiB) for embedded SPI flash /
USB MSC storage partitions.
"""

from __future__ import annotations

import math
import os
import struct
from typing import Dict, List, Set, Tuple

SECTOR = 512
_VALID_SHORT = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~")


def _short_name(name: str, taken: Set[bytes]) -> Tuple[bytes, bool]:
    if "." in name and not name.startswith("."):
        base, ext = name.rsplit(".", 1)
    else:
        base, ext = name, ""
    if 0 < len(base) <= 8 and len(ext) <= 3 and name == name.upper() and not name.endswith(".") and all(c in _VALID_SHORT for c in base + ext):
        s = base.encode().ljust(8, b" ") + ext.encode().ljust(3, b" ")
        if s not in taken:
            return s, False

    def clean(x: str) -> str:
        return "".join(c if c in _VALID_SHORT else "_" for c in x.upper().replace(" ", "").replace(".", ""))

    b, e = clean(base) or "FILE", clean(ext)[:3]
    for i in range(1, 10000):
        tail = f"~{i}"
        cand = (b[: 8 - len(tail)] + tail).encode().ljust(8, b" ") + e.encode().ljust(3, b" ")
        if cand not in taken:
            return cand, True
    raise ValueError("too many short-name collisions")


def _lfn_checksum(short: bytes) -> int:
    s = 0
    for b in short:
        s = (((s & 1) << 7) + (s >> 1) + b) & 0xFF
    return s


def _lfn_entries(name: str, short: bytes) -> List[bytes]:
    chk = _lfn_checksum(short)
    units = list(name.encode("utf-16le"))
    chars = [units[i] | (units[i + 1] << 8) for i in range(0, len(units), 2)]
    n = (len(chars) + 12) // 13
    chars = chars + [0x0000] + [0xFFFF] * (n * 13 - len(chars) - 1) if len(chars) % 13 else chars
    out = []
    for k in range(n, 0, -1):
        seg = chars[(k - 1) * 13: k * 13]
        seq = k | (0x40 if k == n else 0)
        out.append(struct.pack("<B5HBBB6HH2H", seq, *seg[0:5], 0x0F, 0, chk, *seg[5:11], 0, *seg[11:13]))
    return out


def build_fat_partition(
    files: Dict[str, bytes],
    total_size: int,
    label: str = "FLASH",
) -> bytes:
    """Create a FAT12 (or FAT16 if > 4084 clusters) image of exact size *total_size*."""
    if total_size < 64 * 1024 or total_size % SECTOR != 0:
        raise ValueError("FAT flash partition size must be >= 64 KiB and a multiple of 512 bytes")
    total_secs = total_size // SECTOR
    root_entries = 128 if total_size <= 512 * 1024 else 512
    root_secs = (root_entries * 32) // SECTOR
    reserved = 1

    # Pick smallest power-of-2 spc fitting clusters <= 4084 (FAT12) or <= 65524 (FAT16)
    fat_bits = 12
    spc = 1
    fat_secs = 1
    clusters = 0
    for try_spc in (1, 2, 4, 8, 16, 32):
        # Estimate FAT12 then FAT16
        est_c = (total_secs - reserved - root_secs) // try_spc
        for bits in ((12,) if est_c <= 4084 else (16,)):
            fs = math.ceil((est_c + 2) * (1.5 if bits == 12 else 2) / SECTOR)
            c = (total_secs - reserved - 2 * fs - root_secs) // try_spc
            if (bits == 12 and 16 <= c <= 4084) or (bits == 16 and 4085 <= c <= 65524):
                fat_bits, spc, fat_secs, clusters = bits, try_spc, fs, c
                break
        if clusters:
            break
    if not clusters:
        raise ValueError(f"Cannot size FAT12/16 geometry for {total_size} bytes")

    data_start = reserved + 2 * fat_secs + root_secs
    cs = spc * SECTOR
    img = bytearray(total_size)
    fat = [0] * (clusters + 2)
    eoc = 0xFFF if fat_bits == 12 else 0xFFFF
    fat[0] = (0xFF8 if fat_bits == 12 else 0xFFF8)
    fat[1] = eoc
    next_free = [2]

    def alloc(nbytes: int) -> int:
        n = max(1, math.ceil(nbytes / cs))
        first = next_free[0]
        if first + n > clusters + 2:
            raise ValueError("FAT flash partition out of space")
        for c in range(first, first + n - 1):
            fat[c] = c + 1
        fat[first + n - 1] = eoc
        next_free[0] += n
        return first

    # Flatten top-level or nested directories
    tree_dirs: Dict[str, Dict[str, object]] = {"/": {"dirs": {}, "files": {}, "cluster": 0}}
    for path, data in sorted(files.items()):
        parts = [p for p in path.replace("\\", "/").split("/") if p]
        if not parts:
            continue
        cur = "/"
        for comp in parts[:-1]:
            nxt = (cur.rstrip("/") + "/" + comp)
            if comp not in tree_dirs[cur]["dirs"]:  # type: ignore[operator]
                tree_dirs[cur]["dirs"][comp] = nxt  # type: ignore[index]
                tree_dirs[nxt] = {"dirs": {}, "files": {}, "cluster": 0}
            cur = nxt
        tree_dirs[cur]["files"][parts[-1]] = bytes(data)  # type: ignore[index]

    for dpath, meta in tree_dirs.items():
        if dpath != "/":
            meta["cluster"] = alloc(cs)

    vol = label.upper().encode("ascii", "replace")[:11].ljust(11, b" ")
    parent_map = {"/": "/"}
    for dp, meta in tree_dirs.items():
        for _n, child in meta["dirs"].items():  # type: ignore[union-attr]
            parent_map[child] = dp

    def dirent(short: bytes, attr: int, clus: int, sz: int) -> bytes:
        return struct.pack("<11sBBBHHHHHHHI", short, attr, 0, 0, 0, 0x5421, 0x5421, 0, 0, 0x5421, clus & 0xFFFF, sz)

    for dp, meta in tree_dirs.items():
        ents = bytearray()
        taken: Set[bytes] = set()
        if dp == "/":
            ents += dirent(vol, 0x08, 0, 0)
        else:
            pclus = tree_dirs[parent_map[dp]]["cluster"]
            ents += dirent(b".          ", 0x10, int(meta["cluster"]), 0)  # type: ignore[arg-type]
            ents += dirent(b"..         ", 0x10, int(pclus), 0)  # type: ignore[arg-type]
        for sub_name, sub_path in sorted(meta["dirs"].items()):  # type: ignore[union-attr]
            short, lfn = _short_name(sub_name, taken)
            taken.add(short)
            if lfn:
                ents.extend(b"".join(_lfn_entries(sub_name, short)))
            ents += dirent(short, 0x10, int(tree_dirs[sub_path]["cluster"]), 0)  # type: ignore[arg-type]
        for fname, fdata in sorted(meta["files"].items()):  # type: ignore[union-attr]
            short, lfn = _short_name(fname, taken)
            taken.add(short)
            if lfn:
                ents.extend(b"".join(_lfn_entries(fname, short)))
            fc = 0
            if fdata:
                fc = alloc(len(fdata))
                off = (data_start + (fc - 2) * spc) * SECTOR
                img[off: off + len(fdata)] = fdata
            ents += dirent(short, 0x20, fc, len(fdata))
        if dp == "/":
            off = (reserved + 2 * fat_secs) * SECTOR
        else:
            off = (data_start + (int(meta["cluster"]) - 2) * spc) * SECTOR  # type: ignore[arg-type]
        img[off: off + len(ents)] = ents

    if fat_bits == 12:
        fbytes = bytearray(((len(fat) + 1) // 2) * 3)
        for i in range(0, len(fat), 2):
            v0 = fat[i] & 0xFFF
            v1 = fat[i + 1] & 0xFFF if i + 1 < len(fat) else 0
            off = (i // 2) * 3
            fbytes[off] = v0 & 0xFF
            fbytes[off + 1] = ((v0 >> 8) & 0x0F) | ((v1 & 0x0F) << 4)
            fbytes[off + 2] = (v1 >> 4) & 0xFF
        fat_raw = bytes(fbytes)
    else:
        fat_raw = struct.pack(f"<{len(fat)}H", *fat)

    for i in range(2):
        off = (reserved + i * fat_secs) * SECTOR
        img[off: off + len(fat_raw)] = fat_raw

    tot16 = total_secs if total_secs < 0x10000 else 0
    tot32 = 0 if total_secs < 0x10000 else total_secs
    fs_type = b"FAT12   " if fat_bits == 12 else b"FAT16   "
    bs = struct.pack(
        "<3s8sHBHBHHBHHHIIBBBI11s8s",
        b"\xEB\x3C\x90", b"MSWIN4.1", SECTOR, spc, reserved, 2, root_entries, tot16, 0xF8, fat_secs,
        32, 64, 0, tot32, 0x80, 0, 0x29, 0x12345678, vol, fs_type,
    )
    img[0: len(bs)] = bs
    img[510:512] = b"\x55\xAA"
    return bytes(img)


def build_fat_from_dir(host_dir: str, total_size: int, label: str = "FLASH") -> bytes:
    files: Dict[str, bytes] = {}
    base = os.path.normpath(host_dir)
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, base).replace("\\", "/")
            with open(full, "rb") as fh:
                files["/" + rel] = fh.read()
    return build_fat_partition(files, total_size=total_size, label=label)
