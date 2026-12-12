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
from .formats import (
    append_dfu_suffix,
    decode_ihex,
    encode_ihex,
    encode_uf2,
    family_name_for_id,
    pack_kv_blob,
    resolve_family_id,
)
from .littlefs import build_littlefs_from_dir, build_littlefs_image

_SIZE_RE = re.compile(r"^\s*(0x[0-9a-f]+|\d+)\s*(b|k|kb|kib|m|mb|mib)?\s*$")
_VALID_FORMATS = {"bin", "uf2", "hex", "dfu"}


def _load_toml(path: str) -> Dict[str, Any]:
    try:
        import tomllib
    except ImportError:  # pragma: no cover
        import tomli as tomllib  # type: ignore[no-redef]
    with open(path, "rb") as fh:
        return tomllib.loads(fh.read().decode("utf-8-sig"))


def parse_size(val: int | str) -> int:
    if isinstance(val, bool):
        raise ValueError(f"Invalid size/address value: {val!r}")
    if isinstance(val, int):
        if val < 0:
            raise ValueError(f"Size/address cannot be negative: {val}")
        return val
    s = str(val).strip().lower()
    m = _SIZE_RE.match(s)
    if not m:
        raise ValueError(f"Invalid size/address literal: {val!r}")
    num_str, unit = m.group(1), m.group(2)
    base = 16 if num_str.startswith("0x") else 10
    num = int(num_str, base)
    if unit in (None, "b"):
        mult = 1
    elif unit in ("k", "kb", "kib"):
        mult = 1024
    elif unit in ("m", "mb", "mib"):
        mult = 1024 * 1024
    else:  # pragma: no cover
        raise ValueError(f"Unsupported size unit {unit!r}")
    return num * mult


def _encode_inline_file(val: object) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    if isinstance(val, list) and all(isinstance(x, int) and 0 <= x <= 255 for x in val):
        return bytes(val)
    return str(val).encode("utf-8")


@dataclass
class PartitionLayout:
    name: str
    kind: str
    offset: int
    size: int
    payload: bytes

    def to_dict(self, flash_base: int = 0) -> Dict[str, Any]:
        return {
            "name": self.name,
            "kind": self.kind,
            "offset": self.offset,
            "addr": flash_base + self.offset,
            "size": self.size,
            "end_addr": flash_base + self.offset + self.size,
            "payload_size": len(self.payload),
        }


@dataclass
class BuildResult:
    output_dir: str
    outputs: Dict[str, str] = field(default_factory=dict)
    partitions: List[PartitionLayout] = field(default_factory=list)
    flash_base: int = 0
    flash_size: int = 0
    erase_size: int = 4096
    entry_point: Optional[int] = None
    sha256: str = ""
    dry_run: bool = False
    warnings: List[str] = field(default_factory=list)

    @property
    def used_bytes(self) -> int:
        return sum(p.size for p in self.partitions)

    @property
    def free_bytes(self) -> int:
        return max(0, self.flash_size - self.used_bytes)

    def gaps(self) -> List[Tuple[int, int]]:
        gaps: List[Tuple[int, int]] = []
        cursor = 0
        for p in sorted(self.partitions, key=lambda x: x.offset):
            if p.offset > cursor:
                gaps.append((cursor, p.offset - cursor))
            cursor = max(cursor, p.offset + p.size)
        if cursor < self.flash_size:
            gaps.append((cursor, self.flash_size - cursor))
        return gaps

    def to_dict(self) -> Dict[str, Any]:
        return {
            "output_dir": self.output_dir,
            "dry_run": self.dry_run,
            "flash_base": self.flash_base,
            "flash_size": self.flash_size,
            "erase_size": self.erase_size,
            "used_bytes": self.used_bytes,
            "free_bytes": self.free_bytes,
            "entry_point": self.entry_point,
            "sha256": self.sha256,
            "outputs": dict(self.outputs),
            "partitions": [p.to_dict(self.flash_base) for p in self.partitions],
            "gaps": [{"offset": off, "addr": self.flash_base + off, "size": sz} for off, sz in self.gaps()],
            "warnings": list(self.warnings),
        }


def _generate_c_header(
    name: str,
    flash_base: int,
    flash_size: int,
    erase_size: int,
    parts: List[PartitionLayout],
) -> str:
    guard = re.sub(r"[^A-Z0-9_]", "_", name.upper()) + "_PARTITIONS_H"
    lines = [
        f"#ifndef {guard}",
        f"#define {guard}",
        "",
        f"#define FLASH_BASE_ADDR  0x{flash_base:08X}UL",
        f"#define FLASH_TOTAL_SIZE 0x{flash_size:08X}UL",
        f"#define FLASH_ERASE_SIZE 0x{erase_size:08X}UL",
        "",
    ]
    seen_syms: Dict[str, str] = {}
    for p in parts:
        sym = re.sub(r"[^A-Z0-9_]", "_", p.name.upper())
        if sym in seen_syms:
            raise ValueError(
                f"Partition {p.name!r} collides with {seen_syms[sym]!r} on C macro symbol PART_{sym}_*"
            )
        seen_syms[sym] = p.name
        lines.append(f"#define PART_{sym}_OFFSET 0x{p.offset:08X}UL")
        lines.append(f"#define PART_{sym}_ADDR   0x{flash_base + p.offset:08X}UL")
        lines.append(f"#define PART_{sym}_SIZE   0x{p.size:08X}UL")
        lines.append(f"#define PART_{sym}_END    0x{flash_base + p.offset + p.size:08X}UL")
    lines += ["", f"#endif /* {guard} */", ""]
    return "\n".join(lines)


def build_firmware(manifest_path: str, dry_run: bool = False) -> BuildResult:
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
    if flash_size <= 0:
        raise ValueError(f"flash.size must be > 0, got {flash_size}")
    if erase_size <= 0:
        raise ValueError(f"flash.erase_size must be > 0, got {erase_size}")
    fill_raw = int(flash.get("fill", 0xFF))
    if not (0 <= fill_raw <= 0xFF):
        raise ValueError(f"flash.fill must be in 0..255, got {fill_raw}")
    fill_byte = fill_raw

    out_cfg = data.get("output", {})
    out_dir = absp(str(out_cfg.get("dir", "output")))
    formats = [str(f).strip().lower() for f in out_cfg.get("formats", ["bin", "uf2", "hex"])]
    unknown_fmts = [f for f in formats if f not in _VALID_FORMATS]
    if unknown_fmts:
        raise ValueError(
            f"Unknown output format(s) {unknown_fmts}; supported: {', '.join(sorted(_VALID_FORMATS))}"
        )
    emit_header = bool(out_cfg.get("c_header", True))

    uf2_cfg = data.get("uf2", {})
    family_id = resolve_family_id(uf2_cfg.get("family"))
    uf2_payload = int(uf2_cfg.get("payload_size", 256))
    if not (1 <= uf2_payload <= 476):
        raise ValueError(f"uf2.payload_size must be in 1..476, got {uf2_payload}")

    dfu_cfg = data.get("dfu", {})
    dfu_vid = parse_size(dfu_cfg.get("vid", 0xFFFF))
    dfu_pid = parse_size(dfu_cfg.get("pid", 0xFFFF))
    dfu_bcd = parse_size(dfu_cfg.get("bcd_device", 0xFFFF))
    for field_name, val in (("dfu.vid", dfu_vid), ("dfu.pid", dfu_pid), ("dfu.bcd_device", dfu_bcd)):
        if not (0 <= val <= 0xFFFF):
            raise ValueError(f"{field_name} out of 16-bit range: 0x{val:X}")

    raw_parts = data.get("partitions", [])
    if not raw_parts:
        raise ValueError("Manifest defines no [[partitions]]")

    flash_buf = bytearray([fill_byte]) * flash_size
    placed: List[PartitionLayout] = []
    seen_names: set[str] = set()
    entry_point: Optional[int] = None
    sparse_segments: List[Tuple[int, bytes]] = []
    warnings: List[str] = []

    if "uf2" in formats and family_id is None:
        warnings.append("UF2 output enabled without [uf2].family; many bootloaders require a family ID")
    elif "uf2" in formats and family_id is not None and family_name_for_id(family_id) is None:
        warnings.append(f"Using custom UF2 family ID 0x{family_id:08X}")

    for idx, p in enumerate(raw_parts):
        pname = str(p.get("name", f"part{idx}")).strip()
        if not pname:
            raise ValueError(f"Partition #{idx} has an empty name")
        if pname in seen_names:
            raise ValueError(f"Duplicate partition name {pname!r}")
        seen_names.add(pname)

        pkind = str(p.get("type", p.get("kind", "bin"))).lower()
        if "addr" in p and "offset" in p:
            raise ValueError(f"Partition {pname!r} specifies both 'addr' and 'offset'; choose one")
        if "addr" in p:
            offset = parse_size(p["addr"]) - flash_base
        else:
            offset = parse_size(p.get("offset", 0))
        if offset < 0 or offset >= flash_size:
            raise ValueError(f"Partition {pname!r} offset 0x{offset:X} is outside flash (0..0x{flash_size:X})")
        if offset % erase_size != 0 and p.get("align_check", True):
            raise ValueError(f"Partition {pname!r} offset 0x{offset:X} is not aligned to erase_size 0x{erase_size:X}")

        psize = parse_size(p["size"]) if "size" in p else None
        if psize is not None and psize <= 0:
            raise ValueError(f"Partition {pname!r} size must be > 0, got {psize}")
        payload: bytes

        if pkind == "elf":
            if "source" not in p:
                raise ValueError(f"Partition {pname!r} (elf) requires 'source'")
            elf_img = parse_elf(absp(str(p["source"])))
            if entry_point is None:
                entry_point = elf_img.entry_point
            base_addr = flash_base + offset
            payload = elf_img.to_flat_binary(base_addr, size=psize, fill=fill_byte)
        elif pkind == "bin":
            if "source" not in p:
                raise ValueError(f"Partition {pname!r} (bin) requires 'source'")
            with open(absp(str(p["source"])), "rb") as fh:
                payload = fh.read()
        elif pkind == "hex":
            if "source" not in p:
                raise ValueError(f"Partition {pname!r} (hex) requires 'source'")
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
                inline_files = {k: _encode_inline_file(v) for k, v in dict(p.get("files", {})).items()}
                payload = build_littlefs_image(inline_files, block_size=bs, block_count=bcnt)
        elif pkind == "fat":
            if psize is None:
                raise ValueError(f"Partition {pname!r} (fat) requires 'size'")
            lbl = str(p.get("label", pname.upper()[:11]))
            if "source_dir" in p:
                payload = build_fat_from_dir(absp(str(p["source_dir"])), total_size=psize, label=lbl)
            else:
                inline_files = {k: _encode_inline_file(v) for k, v in dict(p.get("files", {})).items()}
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
        if alloc_size == 0:
            raise ValueError(f"Partition {pname!r} resolved to 0 bytes; specify 'size' or non-empty input")
        if len(payload) > alloc_size:
            raise ValueError(f"Partition {pname!r} payload ({len(payload)} B) exceeds allocated size ({alloc_size} B)")
        if offset + alloc_size > flash_size:
            raise ValueError(f"Partition {pname!r} exceeds flash_size ({offset + alloc_size} > {flash_size})")

        for prev in placed:
            if offset < prev.offset + prev.size and prev.offset < offset + alloc_size:
                raise ValueError(
                    f"Partition {pname!r} [0x{offset:X}..0x{offset + alloc_size:X}] overlaps "
                    f"{prev.name!r} [0x{prev.offset:X}..0x{prev.offset + prev.size:X}]"
                )

        if "patch_crc32_offset" in p or "patch_size_offset" in p:
            pbuf = bytearray(payload)
            soff: Optional[int] = None
            coff: Optional[int] = None
            if "patch_size_offset" in p:
                soff = parse_size(p["patch_size_offset"])
                if soff + 4 > len(pbuf):
                    raise ValueError(
                        f"Partition {pname!r} patch_size_offset 0x{soff:X} + 4 exceeds payload ({len(pbuf)} B)"
                    )
                struct.pack_into("<I", pbuf, soff, len(payload))
            if "patch_crc32_offset" in p:
                coff = parse_size(p["patch_crc32_offset"])
                cstart = parse_size(p.get("patch_crc32_start", 0))
                if coff + 4 > len(pbuf):
                    raise ValueError(
                        f"Partition {pname!r} patch_crc32_offset 0x{coff:X} + 4 exceeds payload ({len(pbuf)} B)"
                    )
                if cstart > len(pbuf):
                    raise ValueError(
                        f"Partition {pname!r} patch_crc32_start 0x{cstart:X} exceeds payload ({len(pbuf)} B)"
                    )
                if soff is not None and coff < soff + 4 and soff < coff + 4:
                    raise ValueError(
                        f"Partition {pname!r} patch_size_offset (0x{soff:X}) overlaps patch_crc32_offset (0x{coff:X})"
                    )
                struct.pack_into("<I", pbuf, coff, 0)
                crc = zlib.crc32(pbuf[cstart:]) & 0xFFFFFFFF
                struct.pack_into("<I", pbuf, coff, crc)
            payload = bytes(pbuf)

        flash_buf[offset: offset + len(payload)] = payload
        sparse_segments.append((flash_base + offset, payload))
        placed.append(PartitionLayout(name=pname, kind=pkind, offset=offset, size=alloc_size, payload=payload))

    placed.sort(key=lambda x: x.offset)
    sparse_segments.sort(key=lambda x: x[0])

    full_span = max(p.offset + p.size for p in placed) if not flash.get("pad_full", False) else flash_size
    merged_bin = bytes(flash_buf[:full_span])

    c_header_text = (
        _generate_c_header(name, flash_base, flash_size, erase_size, placed) if emit_header else None
    )

    outputs: Dict[str, str] = {}
    planned_paths: Dict[str, str] = {}
    if "bin" in formats:
        planned_paths["bin"] = os.path.join(out_dir, f"{slug}.bin")
    if "uf2" in formats:
        planned_paths["uf2"] = os.path.join(out_dir, f"{slug}.uf2")
    if "hex" in formats:
        planned_paths["hex"] = os.path.join(out_dir, f"{slug}.hex")
    if "dfu" in formats:
        planned_paths["dfu"] = os.path.join(out_dir, f"{slug}.dfu")
    if emit_header:
        planned_paths["c_header"] = os.path.join(out_dir, "partitions.h")

    if not dry_run:
        os.makedirs(out_dir, exist_ok=True)
        if "bin" in planned_paths:
            with open(planned_paths["bin"], "wb") as fh:
                fh.write(merged_bin)
        if "uf2" in planned_paths:
            uf2_bytes = encode_uf2(sparse_segments, family_id=family_id, payload_size=uf2_payload)
            with open(planned_paths["uf2"], "wb") as fh:
                fh.write(uf2_bytes)
        if "hex" in planned_paths:
            hex_text = encode_ihex(sparse_segments, start_linear_addr=entry_point)
            with open(planned_paths["hex"], "w", encoding="utf-8", newline="\n") as fh:
                fh.write(hex_text)
        if "dfu" in planned_paths:
            dfu_bytes = append_dfu_suffix(merged_bin, vid=dfu_vid, pid=dfu_pid, bcd_device=dfu_bcd)
            with open(planned_paths["dfu"], "wb") as fh:
                fh.write(dfu_bytes)
        if "c_header" in planned_paths and c_header_text is not None:
            with open(planned_paths["c_header"], "w", encoding="utf-8", newline="\n") as fh:
                fh.write(c_header_text)
        outputs = planned_paths
    else:
        outputs = planned_paths

    return BuildResult(
        output_dir=out_dir,
        outputs=outputs,
        partitions=placed,
        flash_base=flash_base,
        flash_size=flash_size,
        erase_size=erase_size,
        entry_point=entry_point,
        sha256=hashlib.sha256(merged_bin).hexdigest(),
        dry_run=dry_run,
        warnings=warnings,
    )
