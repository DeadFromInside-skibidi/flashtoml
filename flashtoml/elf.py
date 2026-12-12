"""
flashtoml.elf — Pure-Python ELF32 / ELF64 PT_LOAD Segment Extractor
===================================================================
Extracts loadable flash segments (``PT_LOAD`` with ``p_filesz > 0``) at their
physical load addresses (``p_paddr``) — equivalent to ``arm-none-eabi-objcopy
-O binary`` without needing GNU binutils installed.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Any, Dict, List

_MACHINE_NAMES: Dict[int, str] = {
    3: "x86",
    8: "MIPS",
    20: "PowerPC",
    40: "ARM",
    62: "x86-64",
    83: "AVR",
    94: "Xtensa",
    183: "AArch64",
    243: "RISC-V",
}


class ElfError(ValueError):
    pass


@dataclass
class ElfSegment:
    paddr: int
    vaddr: int
    memsz: int
    flags: int
    data: bytes

    @property
    def flags_str(self) -> str:
        return (
            ("R" if self.flags & 0x4 else "-")
            + ("W" if self.flags & 0x2 else "-")
            + ("X" if self.flags & 0x1 else "-")
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "paddr": self.paddr,
            "vaddr": self.vaddr,
            "filesz": len(self.data),
            "memsz": self.memsz,
            "flags": self.flags_str,
        }


@dataclass
class ElfImage:
    is_64bit: bool
    endian: str  # '<' | '>'
    machine: int
    entry_point: int
    segments: List[ElfSegment] = field(default_factory=list)

    @property
    def machine_name(self) -> str:
        return _MACHINE_NAMES.get(self.machine, f"EM_{self.machine}")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "class": "ELF64" if self.is_64bit else "ELF32",
            "endian": "little" if self.endian == "<" else "big",
            "machine": self.machine_name,
            "machine_id": self.machine,
            "entry_point": self.entry_point,
            "total_filesz": sum(len(s.data) for s in self.segments),
            "segments": [s.to_dict() for s in self.segments],
        }

    def to_flat_binary(self, base_addr: int, size: int | None = None, fill: int = 0xFF) -> bytes:
        if not self.segments:
            return bytes([fill]) * (size or 0)
        end = max(s.paddr + len(s.data) for s in self.segments)
        out_len = size if size is not None else max(0, end - base_addr)
        buf = bytearray([fill]) * out_len
        placed_ranges: List[tuple[int, int, int]] = []
        for seg in self.segments:
            off = seg.paddr - base_addr
            if off < 0 or off + len(seg.data) > out_len:
                raise ElfError(
                    f"ELF segment at 0x{seg.paddr:08X}..0x{seg.paddr + len(seg.data):08X} "
                    f"falls outside target window 0x{base_addr:08X}..0x{base_addr + out_len:08X}"
                )
            seg_end = seg.paddr + len(seg.data)
            for prev_start, prev_end in ((a, b) for a, b, _ in placed_ranges):
                if seg.paddr < prev_end and prev_start < seg_end:
                    raise ElfError(
                        f"Overlapping ELF PT_LOAD segments at 0x{seg.paddr:08X}..0x{seg_end:08X} "
                        f"and 0x{prev_start:08X}..0x{prev_end:08X}"
                    )
            placed_ranges.append((seg.paddr, seg_end, len(seg.data)))
            buf[off: off + len(seg.data)] = seg.data
        return bytes(buf)


def parse_elf_bytes(data: bytes) -> ElfImage:
    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ElfError("Not a valid ELF binary (missing 0x7F ELF magic)")
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        raise ElfError(f"Unsupported ELF class: {ei_class}")
    if ei_data not in (1, 2):
        raise ElfError(f"Unsupported ELF endianness: {ei_data}")
    is_64 = ei_class == 2
    end = "<" if ei_data == 1 else ">"

    if is_64:
        if len(data) < 64:
            raise ElfError("Truncated ELF64 header")
        _et, machine, _ev, entry, phoff, _shoff, _fl, _ehsz, phentsz, phnum = struct.unpack_from(
            end + "HHIQQQIHHH", data, 16
        )
        min_ph = 56
    else:
        _et, machine, _ev, entry, phoff, _shoff, _fl, _ehsz, phentsz, phnum = struct.unpack_from(
            end + "HHIIIIIHHH", data, 16
        )
        min_ph = 32

    if phnum > 0:
        if phentsz < min_ph:
            raise ElfError(f"Invalid ELF program header entry size {phentsz} (expected >= {min_ph})")
        if phoff == 0 or phoff + phnum * phentsz > len(data):
            raise ElfError("ELF program header table extends past EOF")

    segs: List[ElfSegment] = []
    for i in range(phnum):
        off = phoff + i * phentsz
        if is_64:
            ptype, pflags, p_off, vaddr, paddr, filesz, memsz, _align = struct.unpack_from(end + "IIQQQQQQ", data, off)
        else:
            ptype, p_off, vaddr, paddr, filesz, memsz, pflags, _align = struct.unpack_from(end + "IIIIIIII", data, off)
        if ptype == 1 and filesz > 0:  # PT_LOAD
            if p_off + filesz > len(data):
                raise ElfError(f"ELF segment #{i} data extends past EOF")
            segs.append(ElfSegment(paddr=paddr, vaddr=vaddr, memsz=memsz, flags=pflags, data=data[p_off: p_off + filesz]))

    segs.sort(key=lambda s: s.paddr)
    return ElfImage(is_64bit=is_64, endian=end, machine=machine, entry_point=entry, segments=segs)


def parse_elf(path: str) -> ElfImage:
    with open(path, "rb") as fh:
        return parse_elf_bytes(fh.read())
