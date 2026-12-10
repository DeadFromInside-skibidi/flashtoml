"""
flashtoml.builder — Declarative TOML Firmware Image Compiler
============================================================
Compiles a ``firmware.toml`` partition table into merged ``.bin``, Intel
``.hex``, ``.uf2``, ``.dfu``, and C header (``partitions.h``) artifacts.
"""

from __future__ import annotations

import hashlib
import os
import re
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from .elf import parse_elf
from .fat12 import build_fat_from_dir, build_fat_partition
from .formats import append_dfu_suffix, decode_ihex, encode_ihex, encode_uf2, pack_kv_blob, resolve_family_id
from .littlefs import build_littlefs_from_dir, build_littlefs_image


def _load_toml(path: str) -> Dict[str, Any]:
    try:
        import tomllib
    except ImportError:  # pragma: no cover
        import tomli as tomllib  # type: ignore[no-redef]
    with open(path, "rb") as fh:
        return tomllib.loads(fh.read().decode("utf-8-sig"))


def parse_size(val: int | str) -> int:
    if isinstance(val, int):
        return val
    s = str(val).strip().lower()
    if s.startswith("0x"):
        return int(s, 16)
    mult = 1
    if s.endswith(("k", "kb", "kib")):
        mult = 1024
        s = s.rstrip("kib")
    elif s.endswith(("m", "mb", "mib")):
        mult = 1024 * 1024
        s = s.rstrip("mib")
    return int(s) * mult


@dataclass
class PartitionLayout:
    name: str
    kind: str
    offset: int
    size: int
    payload: bytes


@dataclass
class BuildResult:
    output_dir: str
    outputs: Dict[str, str] = field(default_factory=dict)
    partitions: List[PartitionLayout] = field(default_factory=list)
    flash_base: int = 0
    flash_size: int = 0
    entry_point: Optional[int] = None
    sha256: str = ""


def _generate_c_header(name: str, flash_base: int, flash_size: int, parts: List[PartitionLayout]) -> str:
    guard = re.sub(r"[^A-Z0-9_]", "_", name.upper()) + "_PARTITIONS_H"
    lines = [
        f"#ifndef {guard}",
        f"#define {guard}",
        "",
        f"#define FLASH_BASE_ADDR 0x{flash_base:08X}UL",
        f"#define FLASH_TOTAL_SIZE 0x{flash_size:08X}UL",
        "",
    ]
    for p in parts:
        sym = re.sub(r"[^A-Z0-9_]", "_", p.name.upper())
        lines.append(f"#define PART_{sym}_OFFSET 0x{p.offset:08X}UL")
        lines.append(f"#define PART_{sym}_ADDR   0x{flash_base + p.offset:08X}UL")
        lines.append(f"#define PART_{sym}_SIZE   0x{p.size:08X}UL")
    lines += ["", f"#endif /* {guard} */", ""]
    return "\n".join(lines)


def build_firmware(manifest_path: str) -> BuildResult:
    abs_manifest = os.path.abspath(manifest_path)
    proj_dir = os.path.dirname(abs_manifest)
    data = _load_toml(abs_manifest)

    def absp(p: str) -> str:
        return p if (not p or os.path.isabs(p)) else os.path.join(proj_dir, p)

    name = str(data.get("name", "firmware"))
    slug = re.sub(r"[^a-z0-9_-]+", "-", name.lower()).strip("-_") or "firmware"
    flash = data.get("flash", {})
    flash_base = parse_size(flash.get("base", 0x08000000))
    flash_size = parse_size(flash.get("size", 512 * 1024))
    erase_size = parse_size(flash.get("erase_size", 4096))
    fill_byte = int(flash.get("fill", 0xFF)) & 0xFF

    out_cfg = data.get("output", {})
    out_dir = absp(str(out_cfg.get("dir", "output")))
    formats = [str(f).lower() for f in out_cfg.get("formats", ["bin", "uf2", "hex"])]
    emit_header = bool(out_cfg.get("c_header", True))
    os.makedirs(out_dir, exist_ok=True)

    uf2_cfg = data.get("uf2", {})
    family_id = resolve_family_id(uf2_cfg.get("family"))
    uf2_payload = int(uf2_cfg.get("payload_size", 256))

    dfu_cfg = data.get("dfu", {})
    dfu_vid = parse_size(dfu_cfg.get("vid", 0xFFFF))
    dfu_pid = parse_size(dfu_cfg.get("pid", 0xFFFF))

    raw_parts = data.get("partitions", [])
    if not raw_parts:
        raise ValueError("Manifest defines no [[partitions]]")

    flash_buf = bytearray([fill_byte]) * flash_size
    placed: List[PartitionLayout] = []
    entry_point: Optional[int] = None
    sparse_segments: List[Tuple[int, bytes]] = []

    for idx, p in enumerate(raw_parts):
        pname = str(p.get("name", f"part{idx}"))
        pkind = str(p.get("type", p.get("kind", "bin"))).lower()
        # Allow either offset relative to flash_base or absolute addr
        if "addr" in p:
            offset = parse_size(p["addr"]) - flash_base
        else:
            offset = parse_size(p.get("offset", 0))
        if offset < 0 or offset >= flash_size:
            raise ValueError(f"Partition {pname!r} offset 0x{offset:X} is outside flash (0..0x{flash_size:X})")
        if offset % erase_size != 0 and p.get("align_check", True):
            raise ValueError(f"Partition {pname!r} offset 0x{offset:X} is not aligned to erase_size 0x{erase_size:X}")

        psize = parse_size(p["size"]) if "size" in p else None
        payload: bytes

        if pkind == "elf":
            elf_img = parse_elf(absp(str(p["source"])))
            if entry_point is None:
                entry_point = elf_img.entry_point
            base_addr = flash_base + offset
            payload = elf_img.to_flat_binary(base_addr, size=psize, fill=fill_byte)
        elif pkind == "bin":
            with open(absp(str(p["source"])), "rb") as fh:
                payload = fh.read()
        elif pkind == "hex":
            with open(absp(str(p["source"])), "r", encoding="utf-8") as fh:
                segs, ep = decode_ihex(fh.read())
            if entry_point is None and ep is not None:
                entry_point = ep
            if not segs:
                payload = b""
            else:
                base_addr = flash_base + offset
                end_addr = max(a + len(d) for a, d in segs)
                span = psize if psize is not None else max(0, end_addr - base_addr)
                tmp = bytearray([fill_byte]) * span
                for a, d in segs:
                    rel = a - base_addr
                    if rel < 0 or rel + len(d) > span:
                        raise ValueError(f"HEX segment 0x{a:X} outside partition {pname!r}")
                    tmp[rel: rel + len(d)] = d
                payload = bytes(tmp)
        elif pkind == "littlefs":
            bs = parse_size(p.get("block_size", erase_size))
            if psize is None:
                raise ValueError(f"Partition {pname!r} (littlefs) requires 'size'")
            if psize % bs != 0:
                raise ValueError(f"Partition {pname!r} size {psize} must be a multiple of block_size {bs}")
            bcnt = psize // bs
            if "source_dir" in p:
                payload = build_littlefs_from_dir(absp(str(p["source_dir"])), block_size=bs, block_count=bcnt)
            else:
                inline_files = {k: str(v).encode("utf-8") for k, v in dict(p.get("files", {})).items()}
                payload = build_littlefs_image(inline_files, block_size=bs, block_count=bcnt)
        elif pkind == "fat":
            if psize is None:
                raise ValueError(f"Partition {pname!r} (fat) requires 'size'")
            lbl = str(p.get("label", pname.upper()[:11]))
            if "source_dir" in p:
                payload = build_fat_from_dir(absp(str(p["source_dir"])), total_size=psize, label=lbl)
            else:
                inline_files = {k: str(v).encode("utf-8") for k, v in dict(p.get("files", {})).items()}
                payload = build_fat_partition(inline_files, total_size=psize, label=lbl)
        elif pkind == "kv":
            magic = str(p.get("magic", "FCFG")).encode("ascii")[:4].ljust(4, b"\x00")
            payload = pack_kv_blob(dict(p.get("entries", {})), magic=magic)
        elif pkind == "fill":
            if psize is None:
                raise ValueError(f"Partition {pname!r} (fill) requires 'size'")
            val = int(p.get("value", fill_byte)) & 0xFF
            payload = bytes([val]) * psize
        else:
            raise ValueError(f"Unknown partition type {pkind!r} on {pname!r}")

        alloc_size = psize if psize is not None else len(payload)
        if len(payload) > alloc_size:
            raise ValueError(f"Partition {pname!r} payload ({len(payload)} B) exceeds allocated size ({alloc_size} B)")
        if offset + alloc_size > flash_size:
            raise ValueError(f"Partition {pname!r} exceeds flash_size ({offset + alloc_size} > {flash_size})")

        # Overlap check against already placed partitions
        for prev in placed:
            if offset < prev.offset + prev.size and prev.offset < offset + alloc_size:
                raise ValueError(
                    f"Partition {pname!r} [0x{offset:X}..0x{offset + alloc_size:X}] overlaps "
                    f"{prev.name!r} [0x{prev.offset:X}..0x{prev.offset + prev.size:X}]"
                )

        # Optional header CRC32 / length patching inside payload
        if "patch_crc32_offset" in p or "patch_size_offset" in p:
            pbuf = bytearray(payload)
            if "patch_size_offset" in p:
                soff = parse_size(p["patch_size_offset"])
                struct.pack_into("<I", pbuf, soff, len(payload))
            if "patch_crc32_offset" in p:
                coff = parse_size(p["patch_crc32_offset"])
                cstart = parse_size(p.get("patch_crc32_start", 0))
                struct.pack_into("<I", pbuf, coff, 0)
                crc = zlib.crc32(pbuf[cstart:]) & 0xFFFFFFFF
                struct.pack_into("<I", pbuf, coff, crc)
            payload = bytes(pbuf)

        flash_buf[offset: offset + len(payload)] = payload
        sparse_segments.append((flash_base + offset, payload))
        placed.append(PartitionLayout(name=pname, kind=pkind, offset=offset, size=alloc_size, payload=payload))

    placed.sort(key=lambda x: x.offset)
    sparse_segments.sort(key=lambda x: x[0])

    # Trim full flash image or keep whole flash_size? Whole if requested, or end of last partition
    full_span = max(p.offset + p.size for p in placed) if not flash.get("pad_full", False) else flash_size
    merged_bin = bytes(flash_buf[:full_span])

    outputs: Dict[str, str] = {}
    if "bin" in formats:
        p = os.path.join(out_dir, f"{slug}.bin")
        with open(p, "wb") as fh:
            fh.write(merged_bin)
        outputs["bin"] = p
    if "uf2" in formats:
        p = os.path.join(out_dir, f"{slug}.uf2")
        with open(p, "wb") as fh:
            fh.write(encode_uf2(sparse_segments, family_id=family_id, payload_size=uf2_payload))
        outputs["uf2"] = p
    if "hex" in formats:
        p = os.path.join(out_dir, f"{slug}.hex")
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(encode_ihex(sparse_segments, start_linear_addr=entry_point))
        outputs["hex"] = p
    if "dfu" in formats:
        p = os.path.join(out_dir, f"{slug}.dfu")
        with open(p, "wb") as fh:
            fh.write(append_dfu_suffix(merged_bin, vid=dfu_vid, pid=dfu_pid))
        outputs["dfu"] = p
    if emit_header:
        p = os.path.join(out_dir, "partitions.h")
        with open(p, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(_generate_c_header(name, flash_base, flash_size, placed))
        outputs["c_header"] = p

    return BuildResult(
        output_dir=out_dir,
        outputs=outputs,
        partitions=placed,
        flash_base=flash_base,
        flash_size=flash_size,
        entry_point=entry_point,
        sha256=hashlib.sha256(merged_bin).hexdigest(),
    )
