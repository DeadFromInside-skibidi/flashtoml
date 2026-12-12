"""
flashtoml.inspector — Auto-Detecting Firmware Artifact Inspector, Verifier & Extractor
=====================================================================================
Detects, inspects, verifies, and extracts ELF32/64, UF2, Intel HEX, USB DFU 1.1,
LittleFS v2, FAT12/FAT16, FCFG KV blobs, and ``firmware.toml`` manifests.
"""

from __future__ import annotations

import os
import struct
from typing import Any, Dict, List, Optional, Tuple

from .builder import build_firmware
from .elf import ElfError, parse_elf_bytes
from .fat12 import read_fat_partition
from .formats import (
    UF2_MAGIC_START0,
    UF2_MAGIC_START1,
    append_dfu_suffix,
    decode_ihex,
    decode_uf2,
    encode_ihex,
    encode_uf2,
    family_name_for_id,
    merge_uf2_blocks,
    parse_dfu_suffix,
    resolve_family_id,
    unpack_kv_blob,
)
from .littlefs import _detect_littlefs_block_size, read_littlefs_image


def _looks_like_ihex(data: bytes) -> bool:
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return False
    for raw in text.splitlines():
        s = raw.strip()
        if not s:
            continue
        return s.startswith(":")
    return False


def detect_kind(path: str, data: Optional[bytes] = None) -> str:
    """Detect artifact kind by magic bytes first, then extension hints."""
    ext = os.path.splitext(path)[1].lower()
    if data is None:
        with open(path, "rb") as fh:
            data = fh.read()

    if ext == ".dfu" or (len(data) >= 16 and data[-8:-5] == b"UFD" and data[-5] == 16):
        return "dfu"
    if len(data) >= 4 and data[:4] == b"\x7fELF":
        return "elf"
    if len(data) >= 8:
        m0, m1 = struct.unpack_from("<II", data, 0)
        if m0 == UF2_MAGIC_START0 and m1 == UF2_MAGIC_START1:
            return "uf2"
    if len(data) >= 12 and data[:4] == b"FCFG":
        return "fcfg"
    if _detect_littlefs_block_size(data) is not None:
        return "littlefs"
    if len(data) >= 512 and data[510:512] == b"\x55\xAA":
        if b"FAT12" in data[54:62] or b"FAT16" in data[54:62] or ext in (".fat", ".img"):
            return "fat"
    if ext == ".toml":
        return "toml"
    if ext == ".hex" or _looks_like_ihex(data):
        return "ihex"
    if ext == ".uf2":
        return "uf2"
    if ext == ".dfu":
        return "dfu"
    if ext == ".elf":
        return "elf"
    if ext in (".lfs", ".littlefs"):
        return "littlefs"
    if ext in (".fat", ".fat12", ".fat16"):
        return "fat"
    return "unknown"


def _safe_join_extract(root_dir: str, rel_path: str) -> str:
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        raise ValueError(f"Unsafe archive member path {rel_path!r}")
    dest = os.path.abspath(os.path.join(root_dir, *parts))
    root_abs = os.path.abspath(root_dir)
    if not (dest == root_abs or dest.startswith(root_abs + os.sep)):
        raise ValueError(f"Path traversal blocked: {rel_path!r}")
    return dest


def inspect_target(path: str, block_size: Optional[int] = None) -> Dict[str, Any]:
    """Inspect any supported firmware artifact and return a JSON-serializable summary."""
    abs_path = os.path.abspath(path)
    if not os.path.isfile(abs_path):
        raise FileNotFoundError(f"File not found: {path}")
    with open(abs_path, "rb") as fh:
        raw = fh.read()
    kind = detect_kind(abs_path, raw)

    if kind == "elf":
        img = parse_elf_bytes(raw)
        d = img.to_dict()
        d.update({"kind": "elf", "path": abs_path, "file_size": len(raw)})
        return d

    if kind == "uf2":
        blocks, fam = decode_uf2(raw)
        ranges = merge_uf2_blocks(blocks)
        return {
            "kind": "uf2",
            "path": abs_path,
            "file_size": len(raw),
            "block_count": len(blocks),
            "family_id": fam,
            "family_name": family_name_for_id(fam),
            "payload_bytes": sum(len(b[1]) for b in blocks),
            "segments": [
                {"addr": a, "end_addr": a + len(d), "size": len(d)} for a, d in ranges
            ],
        }

    if kind == "ihex":
        text = raw.decode("utf-8-sig")
        segs, ep = decode_ihex(text)
        return {
            "kind": "ihex",
            "path": abs_path,
            "file_size": len(raw),
            "entry_point": ep,
            "payload_bytes": sum(len(d) for _, d in segs),
            "segments": [
                {"addr": a, "end_addr": a + len(d), "size": len(d)} for a, d in segs
            ],
        }

    if kind == "dfu":
        _payload, meta = parse_dfu_suffix(raw)
        return {"kind": "dfu", "path": abs_path, **meta}

    if kind == "littlefs":
        info = read_littlefs_image(raw, block_size=block_size)
        return {
            "kind": "littlefs",
            "path": abs_path,
            "file_size": len(raw),
            "version": f"{info.superblock.version >> 16}.{info.superblock.version & 0xFFFF}",
            "block_size": info.superblock.block_size,
            "block_count": info.superblock.block_count,
            "dirs": list(info.dirs),
            "files": {k: len(v) for k, v in sorted(info.files.items())},
        }

    if kind == "fat":
        info = read_fat_partition(raw)
        return {
            "kind": f"fat{info.fat_bits}",
            "path": abs_path,
            "file_size": len(raw),
            "fat_bits": info.fat_bits,
            "label": info.label,
            "total_size": info.total_size,
            "cluster_size": info.cluster_size,
            "cluster_count": info.cluster_count,
            "free_clusters": info.free_clusters,
            "dirs": list(info.dirs),
            "files": {k: len(v) for k, v in sorted(info.files.items())},
            "problems": list(info.problems),
        }

    if kind == "fcfg":
        magic, entries = unpack_kv_blob(raw)
        return {
            "kind": "fcfg",
            "path": abs_path,
            "file_size": len(raw),
            "magic": magic.decode("ascii", errors="replace"),
            "entries": {
                k: (v.hex() if isinstance(v, bytes) else v) for k, v in entries.items()
            },
        }

    if kind == "toml":
        res = build_firmware(abs_path, dry_run=True)
        d = res.to_dict()
        d.update({"kind": "toml", "path": abs_path})
        return d

    raise ValueError(f"Unrecognized firmware artifact format: {path}")


def verify_target(path: str, block_size: Optional[int] = None) -> Dict[str, Any]:
    """Verify any supported artifact without raising on malformed files."""
    abs_path = os.path.abspath(path)
    problems: List[str] = []
    warnings: List[str] = []
    kind = "unknown"
    details: Dict[str, Any] = {}

    try:
        if not os.path.isfile(abs_path):
            raise FileNotFoundError(f"File not found: {path}")
        with open(abs_path, "rb") as fh:
            raw = fh.read()
        kind = detect_kind(abs_path, raw)
        details = inspect_target(abs_path, block_size=block_size)
        problems.extend(details.get("problems", []))
        warnings.extend(details.get("warnings", []))
        if kind == "elf" and not details.get("segments"):
            problems.append("ELF contains no loadable PT_LOAD segments")
        if kind == "uf2" and details.get("family_id") is None:
            warnings.append("UF2 has no family ID flag set")
    except (OSError, ValueError, ElfError, UnicodeDecodeError) as exc:
        problems.append(str(exc))

    return {
        "ok": len(problems) == 0,
        "kind": kind,
        "path": abs_path,
        "problems": problems,
        "warnings": warnings,
        "details": details,
    }


def extract_target(path: str, out_dir: str, block_size: Optional[int] = None) -> Dict[str, Any]:
    """Extract filesystem entries or binary payloads from a firmware artifact into *out_dir*."""
    abs_path = os.path.abspath(path)
    with open(abs_path, "rb") as fh:
        raw = fh.read()
    kind = detect_kind(abs_path, raw)
    os.makedirs(out_dir, exist_ok=True)
    written: List[str] = []
    stem = os.path.splitext(os.path.basename(abs_path))[0]

    if kind in ("littlefs", "fat"):
        files = (
            read_littlefs_image(raw, block_size=block_size).files
            if kind == "littlefs"
            else read_fat_partition(raw).files
        )
        for vpath, content in sorted(files.items()):
            dest = _safe_join_extract(out_dir, vpath.lstrip("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as fh:
                fh.write(content)
            written.append(dest)
        return {"kind": kind, "output_dir": os.path.abspath(out_dir), "files": written}

    if kind == "dfu":
        payload, meta = parse_dfu_suffix(raw)
        dest = os.path.join(out_dir, f"{stem}.bin")
        with open(dest, "wb") as fh:
            fh.write(payload)
        written.append(dest)
        return {"kind": kind, "output_dir": os.path.abspath(out_dir), "files": written, "meta": meta}

    if kind == "uf2":
        blocks, fam = decode_uf2(raw)
        segs = merge_uf2_blocks(blocks)
        for idx, (addr, data) in enumerate(segs):
            suffix = "" if len(segs) == 1 else f"_0x{addr:08X}_{idx}"
            dest = os.path.join(out_dir, f"{stem}{suffix}.bin")
            with open(dest, "wb") as fh:
                fh.write(data)
            written.append(dest)
        return {"kind": kind, "family_id": fam, "output_dir": os.path.abspath(out_dir), "files": written}

    if kind == "ihex":
        segs, ep = decode_ihex(raw.decode("utf-8-sig"))
        for idx, (addr, data) in enumerate(segs):
            suffix = "" if len(segs) == 1 else f"_0x{addr:08X}_{idx}"
            dest = os.path.join(out_dir, f"{stem}{suffix}.bin")
            with open(dest, "wb") as fh:
                fh.write(data)
            written.append(dest)
        return {"kind": kind, "entry_point": ep, "output_dir": os.path.abspath(out_dir), "files": written}

    if kind == "elf":
        img = parse_elf_bytes(raw)
        if not img.segments:
            raise ElfError("ELF contains no loadable PT_LOAD segments")
        base_addr = img.segments[0].paddr
        flat = img.to_flat_binary(base_addr)
        dest = os.path.join(out_dir, f"{stem}.bin")
        with open(dest, "wb") as fh:
            fh.write(flat)
        written.append(dest)
        return {
            "kind": kind,
            "base_addr": base_addr,
            "entry_point": img.entry_point,
            "output_dir": os.path.abspath(out_dir),
            "files": written,
        }

    raise ValueError(f"Cannot extract contents from artifact type {kind!r}")


def convert_firmware(
    input_path: str,
    output_path: str,
    target_format: Optional[str] = None,
    base_addr: int = 0,
    family: str | int | None = None,
    payload_size: int = 256,
    vid: int = 0xFFFF,
    pid: int = 0xFFFF,
    bcd_device: int = 0xFFFF,
) -> Dict[str, Any]:
    """Convert between ``.elf``, ``.bin``, ``.hex``, ``.uf2``, and ``.dfu``."""
    abs_in = os.path.abspath(input_path)
    abs_out = os.path.abspath(output_path)
    fmt = (target_format or os.path.splitext(abs_out)[1].lstrip(".")).lower()
    if fmt not in ("bin", "uf2", "hex", "dfu"):
        raise ValueError(f"Unsupported conversion target format {fmt!r}; expected bin, uf2, hex, or dfu")

    with open(abs_in, "rb") as fh:
        raw = fh.read()
    in_kind = detect_kind(abs_in, raw)
    entry_point: Optional[int] = None
    in_family: Optional[int] = None

    segments: List[Tuple[int, bytes]]
    if in_kind == "elf":
        img = parse_elf_bytes(raw)
        if not img.segments:
            raise ElfError("ELF contains no loadable PT_LOAD segments")
        entry_point = img.entry_point
        segments = [(s.paddr, s.data) for s in img.segments]
    elif in_kind == "uf2":
        blocks, in_family = decode_uf2(raw)
        segments = merge_uf2_blocks(blocks)
    elif in_kind == "ihex":
        segments, entry_point = decode_ihex(raw.decode("utf-8-sig"))
    elif in_kind == "dfu":
        payload, _ = parse_dfu_suffix(raw)
        segments = [(base_addr, payload)]
    else:
        # Raw binary input
        segments = [(base_addr, raw)]

    if not segments:
        raise ValueError(f"Input {input_path!r} contains no data segments")

    fam_id = resolve_family_id(family) if family is not None else in_family
    os.makedirs(os.path.dirname(abs_out) or ".", exist_ok=True)

    if fmt == "uf2":
        out_bytes = encode_uf2(segments, family_id=fam_id, payload_size=payload_size)
        with open(abs_out, "wb") as fh:
            fh.write(out_bytes)
        written_size = len(out_bytes)
    elif fmt == "hex":
        out_text = encode_ihex(segments, start_linear_addr=entry_point)
        with open(abs_out, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(out_text)
        written_size = len(out_text.encode("utf-8"))
    elif fmt == "bin":
        min_addr = segments[0][0]
        end_addr = max(a + len(d) for a, d in segments)
        flat = bytearray(b"\xFF" * (end_addr - min_addr))
        for a, d in segments:
            flat[a - min_addr: a - min_addr + len(d)] = d
        with open(abs_out, "wb") as fh:
            fh.write(flat)
        written_size = len(flat)
    else:  # dfu
        min_addr = segments[0][0]
        end_addr = max(a + len(d) for a, d in segments)
        flat = bytearray(b"\xFF" * (end_addr - min_addr))
        for a, d in segments:
            flat[a - min_addr: a - min_addr + len(d)] = d
        out_bytes = append_dfu_suffix(bytes(flat), vid=vid, pid=pid, bcd_device=bcd_device)
        with open(abs_out, "wb") as fh:
            fh.write(out_bytes)
        written_size = len(out_bytes)

    return {
        "input_kind": in_kind,
        "output_format": fmt,
        "input": abs_in,
        "output": abs_out,
        "segments": len(segments),
        "family_id": fam_id,
        "output_size": written_size,
    }
