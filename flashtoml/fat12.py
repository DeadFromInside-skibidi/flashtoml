"""
flashtoml.fat12 — Minimal FAT12/FAT16 Flash Partition Builder & Verifier
========================================================================
Builds and verifies small FAT12/FAT16 images (64 KiB – 32 MiB) for embedded
SPI flash / USB MSC storage partitions, with VFAT LFN support.
"""

from __future__ import annotations

import math
import os
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

SECTOR = 512
_VALID_SHORT = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#$%&'()-@^_`{}~")
_ILLEGAL_FAT_CHARS = set('<>:"/\\|?*')


@dataclass
class FatInfo:
    fat_bits: int
    label: str
    total_size: int
    sector_size: int
    cluster_size: int
    cluster_count: int
    free_clusters: int
    dirs: List[str] = field(default_factory=list)
    files: Dict[str, bytes] = field(default_factory=dict)
    problems: List[str] = field(default_factory=list)


def _validate_fat_component(comp: str) -> None:
    if not comp or comp in (".", ".."):
        raise ValueError(f"Invalid FAT path component {comp!r}")
    if len(comp) > 255:
        raise ValueError(f"FAT filename exceeds 255 characters: {comp!r}")
    if any(ord(c) < 0x20 or c in _ILLEGAL_FAT_CHARS for c in comp):
        raise ValueError(f"FAT filename contains illegal character: {comp!r}")


def _short_name(name: str, taken: Set[bytes]) -> Tuple[bytes, bool]:
    if "." in name and not name.startswith("."):
        base, ext = name.rsplit(".", 1)
    else:
        base, ext = name, ""
    if (
        0 < len(base) <= 8
        and len(ext) <= 3
        and name == name.upper()
        and not name.endswith(".")
        and all(c in _VALID_SHORT for c in base + ext)
    ):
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
    volume_id: int = 0x12345678,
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
        est_c = (total_secs - reserved - root_secs) // try_spc
        candidates = (12, 16) if est_c <= 4200 else (16,)
        for bits in candidates:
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
    fat[0] = 0xFF8 if fat_bits == 12 else 0xFFF8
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

    # Build directory tree with path & case-insensitive collision checks
    tree_dirs: Dict[str, Dict[str, object]] = {
        "/": {"dirs": {}, "files": {}, "seen_ci": set(), "cluster": 0, "short": {}}
    }
    for path, data in sorted(files.items()):
        raw_parts = path.replace("\\", "/").strip("/").split("/")
        if not raw_parts or raw_parts == [""]:
            raise ValueError(f"Empty FAT file path: {path!r}")
        for comp in raw_parts:
            _validate_fat_component(comp)
        cur = "/"
        for comp in raw_parts[:-1]:
            nxt = cur.rstrip("/") + "/" + comp
            seen_ci: Set[str] = tree_dirs[cur]["seen_ci"]  # type: ignore[assignment]
            dirs_map: Dict[str, str] = tree_dirs[cur]["dirs"]  # type: ignore[assignment]
            if comp not in dirs_map:
                if comp.lower() in seen_ci:
                    raise ValueError(f"Case-insensitive FAT name collision in {cur}: {comp!r}")
                seen_ci.add(comp.lower())
                dirs_map[comp] = nxt
                tree_dirs[nxt] = {"dirs": {}, "files": {}, "seen_ci": set(), "cluster": 0, "short": {}}
            cur = nxt
        fname = raw_parts[-1]
        seen_ci = tree_dirs[cur]["seen_ci"]  # type: ignore[assignment]
        if fname.lower() in seen_ci:
            raise ValueError(f"Case-insensitive FAT name collision in {cur}: {fname!r}")
        seen_ci.add(fname.lower())
        tree_dirs[cur]["files"][fname] = bytes(data)  # type: ignore[index]

    # Precompute short/LFN slot sizes so multi-cluster subdirectories allocate accurately
    dir_byte_sizes: Dict[str, int] = {}
    for dp, meta in tree_dirs.items():
        taken: Set[bytes] = set()
        slot_count = 1 if dp == "/" else 2  # volume label on root, '.' + '..' on subdirs
        for sub_name in sorted(meta["dirs"]):  # type: ignore[arg-type]
            short, lfn = _short_name(sub_name, taken)
            taken.add(short)
            meta["short"][("d", sub_name)] = (short, lfn)  # type: ignore[index]
            slot_count += 1 + (len(_lfn_entries(sub_name, short)) if lfn else 0)
        for fname in sorted(meta["files"]):  # type: ignore[arg-type]
            short, lfn = _short_name(fname, taken)
            taken.add(short)
            meta["short"][("f", fname)] = (short, lfn)  # type: ignore[index]
            slot_count += 1 + (len(_lfn_entries(fname, short)) if lfn else 0)
        dir_byte_sizes[dp] = slot_count * 32

    if dir_byte_sizes["/"] > root_entries * 32:
        raise ValueError(
            f"FAT root directory overflow ({dir_byte_sizes['/'] // 32} entries > {root_entries} max)"
        )

    for dp in sorted(tree_dirs):
        if dp != "/":
            tree_dirs[dp]["cluster"] = alloc(max(cs, dir_byte_sizes[dp]))

    vol = (label.strip().upper() or "FLASH").encode("ascii", "replace")[:11].ljust(11, b" ")
    parent_map = {"/": "/"}
    for dp, meta in tree_dirs.items():
        for _n, child in meta["dirs"].items():  # type: ignore[union-attr]
            parent_map[child] = dp

    def dirent(short: bytes, attr: int, clus: int, sz: int) -> bytes:
        return struct.pack("<11sBBBHHHHHHHI", short, attr, 0, 0, 0, 0x5421, 0x5421, 0, 0, 0x5421, clus & 0xFFFF, sz)

    for dp, meta in tree_dirs.items():
        ents = bytearray()
        if dp == "/":
            ents += dirent(vol, 0x08, 0, 0)
        else:
            pclus = tree_dirs[parent_map[dp]]["cluster"]
            ents += dirent(b".          ", 0x10, int(meta["cluster"]), 0)  # type: ignore[arg-type]
            ents += dirent(b"..         ", 0x10, int(pclus), 0)  # type: ignore[arg-type]
        for sub_name, sub_path in sorted(meta["dirs"].items()):  # type: ignore[union-attr]
            short, lfn = meta["short"][("d", sub_name)]  # type: ignore[index]
            if lfn:
                ents.extend(b"".join(_lfn_entries(sub_name, short)))
            ents += dirent(short, 0x10, int(tree_dirs[sub_path]["cluster"]), 0)  # type: ignore[arg-type]
        for fname, fdata in sorted(meta["files"].items()):  # type: ignore[union-attr]
            short, lfn = meta["short"][("f", fname)]  # type: ignore[index]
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
        32, 64, 0, tot32, 0x80, 0, 0x29, volume_id & 0xFFFFFFFF, vol, fs_type,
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


# ---------------------------------------------------------------------------
# Reader & Verifier
# ---------------------------------------------------------------------------


def _decode_short_name(raw11: bytes) -> str:
    base = raw11[:8].rstrip(b" ").decode("ascii", errors="replace")
    ext = raw11[8:11].rstrip(b" ").decode("ascii", errors="replace")
    return f"{base}.{ext}" if ext else base


def _decode_lfn_piece(entry: bytes) -> Tuple[int, int, str]:
    seq = entry[0]
    chk = entry[13]
    u16 = entry[1:11] + entry[14:26] + entry[28:32]
    chars: List[int] = []
    for i in range(0, 26, 2):
        code = u16[i] | (u16[i + 1] << 8)
        if code in (0x0000, 0xFFFF):
            break
        chars.append(code)
    text = bytes(b for ch in chars for b in (ch & 0xFF, (ch >> 8) & 0xFF)).decode("utf-16le", errors="replace")
    return seq, chk, text


def read_fat_partition(img: bytes) -> FatInfo:
    """Parse and verify a FAT12/FAT16 flash partition image."""
    if len(img) < SECTOR:
        raise ValueError("FAT image shorter than 512-byte boot sector")
    if img[510:512] != b"\x55\xAA":
        raise ValueError("FAT boot sector missing 0x55AA signature")

    (
        _jmp, _oem, bps, spc, reserved, num_fats, root_entries, tot16,
        _media, fat_secs, _spt, _heads, _hidden, tot32, _drv, _res1,
        bootsig, _volid, raw_label, raw_fstype,
    ) = struct.unpack_from("<3s8sHBHBHHBHHHIIBBBI11s8s", img, 0)

    if bps != SECTOR:
        raise ValueError(f"Unsupported FAT bytes/sector {bps} (expected 512)")
    if spc == 0 or (spc & (spc - 1)) != 0:
        raise ValueError(f"Invalid FAT sectors/cluster {spc}")
    if reserved < 1 or num_fats < 1 or fat_secs < 1 or root_entries < 1:
        raise ValueError("Invalid FAT BPB geometry (zero reserved/FAT/root count)")

    tot_secs = tot16 if tot16 != 0 else tot32
    if tot_secs == 0 or tot_secs * SECTOR > len(img):
        raise ValueError(f"FAT volume size ({tot_secs * SECTOR} B) exceeds image size ({len(img)} B)")

    root_secs = (root_entries * 32 + SECTOR - 1) // SECTOR
    data_start = reserved + num_fats * fat_secs + root_secs
    if data_start >= tot_secs:
        raise ValueError("FAT metadata exceeds total volume sectors")
    clusters = (tot_secs - data_start) // spc
    if clusters < 1 or clusters >= 65525:
        raise ValueError(f"Cluster count {clusters} is not FAT12/FAT16 (FAT32 unsupported)")

    fat_bits = 12 if clusters < 4085 else 16
    fat_byte_len = fat_secs * SECTOR
    fat0_off = reserved * SECTOR
    fat0_raw = img[fat0_off: fat0_off + fat_byte_len]
    problems: List[str] = []

    for fi in range(1, num_fats):
        foff = (reserved + fi * fat_secs) * SECTOR
        if img[foff: foff + fat_byte_len] != fat0_raw:
            problems.append(f"FAT copy #{fi + 1} differs from primary FAT")

    fat: List[int] = [0] * (clusters + 2)
    if fat_bits == 12:
        need = ((clusters + 2) * 3 + 1) // 2
        if len(fat0_raw) < need:
            raise ValueError("FAT12 table truncated")
        for i in range(clusters + 2):
            off = (i * 3) // 2
            pair = fat0_raw[off] | (fat0_raw[off + 1] << 8)
            fat[i] = (pair & 0xFFF) if (i % 2 == 0) else ((pair >> 4) & 0xFFF)
        eoc_min = 0xFF8
        bad_val = 0xFF7
    else:
        need = (clusters + 2) * 2
        if len(fat0_raw) < need:
            raise ValueError("FAT16 table truncated")
        fat = list(struct.unpack_from(f"<{clusters + 2}H", fat0_raw, 0))
        eoc_min = 0xFFF8
        bad_val = 0xFFF7

    free_clusters = sum(1 for c in fat[2:] if c == 0)
    cs = spc * SECTOR
    label = raw_label.decode("ascii", errors="replace").strip() if bootsig == 0x29 else ""
    expected_fs = "FAT12" if fat_bits == 12 else "FAT16"
    actual_fs = raw_fstype.decode("ascii", errors="replace").strip()
    if bootsig == 0x29 and actual_fs and not actual_fs.startswith(expected_fs):
        problems.append(f"FAT BPB FilSysType {actual_fs!r} does not match {expected_fs}")

    def read_chain(start_clus: int, context: str) -> bytes:
        if start_clus < 2 or start_clus >= clusters + 2:
            raise ValueError(f"FAT chain for {context} starts at out-of-range cluster {start_clus}")
        out = bytearray()
        seen: Set[int] = set()
        cur = start_clus
        while True:
            if cur in seen:
                raise ValueError(f"FAT cluster loop at {cur} in {context}")
            seen.add(cur)
            off = (data_start + (cur - 2) * spc) * SECTOR
            out.extend(img[off: off + cs])
            nxt = fat[cur]
            if nxt >= eoc_min:
                break
            if nxt == 0 or nxt == bad_val or nxt < 2 or nxt >= clusters + 2:
                raise ValueError(f"Invalid next cluster {nxt} at cluster {cur} in {context}")
            cur = nxt
        return bytes(out)

    info = FatInfo(
        fat_bits=fat_bits,
        label=label,
        total_size=tot_secs * SECTOR,
        sector_size=SECTOR,
        cluster_size=cs,
        cluster_count=clusters,
        free_clusters=free_clusters,
        dirs=["/"],
        problems=problems,
    )
    visited_dirs: Set[int] = set()

    def parse_dir_bytes(raw_dir: bytes, prefix: str, dir_clus: int, parent_clus: int) -> None:
        nonlocal label
        lfn_stack: List[Tuple[int, int, str]] = []
        saw_dot = False
        saw_dotdot = False

        for pos in range(0, len(raw_dir) - 31, 32):
            ent = raw_dir[pos: pos + 32]
            first = ent[0]
            if first == 0x00:
                break
            if first == 0xE5:
                lfn_stack.clear()
                continue
            attr = ent[11]
            if attr == 0x0F:
                lfn_stack.append(_decode_lfn_piece(ent))
                continue
            if attr & 0x08:  # Volume label
                if prefix == "/":
                    lbl = ent[:11].decode("ascii", errors="replace").strip()
                    if lbl:
                        label = lbl
                lfn_stack.clear()
                continue

            short_raw = ent[:11]
            clus_hi, clus_lo, fsize = struct.unpack_from("<H4xHI", ent, 20)
            start_clus = clus_lo | (clus_hi << 16)
            short_name = _decode_short_name(short_raw)

            if short_raw == b".          ":
                saw_dot = True
                if dir_clus != 0 and start_clus != dir_clus:
                    info.problems.append(f"{prefix}: '.' cluster {start_clus} != {dir_clus}")
                lfn_stack.clear()
                continue
            if short_raw == b"..         ":
                saw_dotdot = True
                if dir_clus != 0 and start_clus != parent_clus:
                    info.problems.append(f"{prefix}: '..' cluster {start_clus} != {parent_clus}")
                lfn_stack.clear()
                continue

            display_name = short_name
            if lfn_stack:
                expected_chk = _lfn_checksum(short_raw)
                # Stored on disk in reverse order (N|0x40 down to 1)
                ordered = list(reversed(lfn_stack))
                chk_ok = all(chk == expected_chk for _, chk, _ in ordered)
                seq_ok = [seq & 0x1F for seq, _, _ in ordered] == list(range(1, len(ordered) + 1)) and bool(
                    ordered[-1][0] & 0x40
                )
                if chk_ok and seq_ok:
                    display_name = "".join(part for _, _, part in ordered)
                else:
                    info.problems.append(f"{prefix}/{short_name}: invalid VFAT LFN checksum or sequence")
                lfn_stack.clear()

            full_path = prefix.rstrip("/") + "/" + display_name
            if attr & 0x10:
                if start_clus in visited_dirs:
                    raise ValueError(f"Directory cycle at cluster {start_clus} ({full_path})")
                visited_dirs.add(start_clus)
                info.dirs.append(full_path)
                sub_bytes = read_chain(start_clus, full_path)
                parse_dir_bytes(sub_bytes, full_path, start_clus, dir_clus)
            else:
                if fsize == 0:
                    data = b""
                else:
                    chain_bytes = read_chain(start_clus, full_path)
                    if len(chain_bytes) < fsize:
                        raise ValueError(f"{full_path}: FAT chain shorter than declared size {fsize}")
                    data = chain_bytes[:fsize]
                info.files[full_path] = data

        if dir_clus != 0 and (not saw_dot or not saw_dotdot):
            info.problems.append(f"{prefix}: missing '.' or '..' directory entry")

    root_off = (reserved + num_fats * fat_secs) * SECTOR
    root_bytes = img[root_off: root_off + root_entries * 32]
    parse_dir_bytes(root_bytes, "/", 0, 0)
    info.label = label
    return info


def verify_fat_partition(img: bytes) -> List[str]:
    try:
        info = read_fat_partition(img)
        return list(info.problems)
    except ValueError as exc:
        return [str(exc)]
