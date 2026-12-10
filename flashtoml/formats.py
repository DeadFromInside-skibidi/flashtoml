"""
flashtoml.formats — UF2, Intel HEX, USB DFU 1.1, CRC & Config Blobs
===================================================================
Pure-Python encoders, decoders, and verifiers for common embedded flashing
containers and metadata structures.
"""

from __future__ import annotations

import struct
import zlib
from typing import Dict, List, Optional, Tuple

UF2_MAGIC_START0 = 0x0A324655
UF2_MAGIC_START1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
UF2_FLAG_FAMILY_ID = 0x00002000

# Microsoft UF2 official family IDs (https://github.com/microsoft/uf2)
FAMILIES: Dict[str, int] = {
    "rp2040": 0xE48BFF56,
    "rp2350-arm-s": 0xE48BFF59,
    "rp2350-riscv": 0xE48BFF5A,
    "rp2350-arm-ns": 0xE48BFF5B,
    "stm32f1": 0x5EE21072,
    "stm32f4": 0x57755A57,
    "stm32g4": 0x4C71240A,
    "stm32h7": 0x6DB66082,
    "stm32l4": 0x00FF6919,
    "esp32": 0x1C5F21B0,
    "esp32s2": 0xBFDD4EEE,
    "esp32s3": 0xC47E5767,
    "esp32c3": 0xD42BA06C,
    "nrf52": 0xADA52840,
    "samd21": 0x68ED2B88,
    "samd51": 0x55114460,
}


def resolve_family_id(family: str | int | None) -> Optional[int]:
    if family is None or family == "":
        return None
    if isinstance(family, int):
        return family
    low = family.strip().lower()
    if low in FAMILIES:
        return FAMILIES[low]
    if low.startswith("0x"):
        return int(low, 16)
    raise ValueError(f"Unknown UF2 family {family!r}; run 'flashtoml families' for known IDs")


def encode_uf2(
    segments: List[Tuple[int, bytes]],
    family_id: Optional[int] = None,
    payload_size: int = 256,
) -> bytes:
    """Pack ``[(addr, bytes), ...]`` into 512-byte UF2 blocks."""
    if not (1 <= payload_size <= 476):
        raise ValueError("UF2 payload_size must be in 1..476")
    chunks: List[Tuple[int, bytes]] = []
    for addr, data in segments:
        for off in range(0, len(data), payload_size):
            chunks.append((addr + off, data[off: off + payload_size]))
    total = len(chunks)
    flags = UF2_FLAG_FAMILY_ID if family_id is not None else 0
    extra = family_id if family_id is not None else 0
    out = bytearray()
    for idx, (addr, payload) in enumerate(chunks):
        padded = payload.ljust(476, b"\x00")
        hdr = struct.pack(
            "<IIIIIIII",
            UF2_MAGIC_START0,
            UF2_MAGIC_START1,
            flags,
            addr & 0xFFFFFFFF,
            len(payload),
            idx,
            total,
            extra & 0xFFFFFFFF,
        )
        out.extend(hdr)
        out.extend(padded)
        out.extend(struct.pack("<I", UF2_MAGIC_END))
    return bytes(out)


def decode_uf2(data: bytes) -> Tuple[List[Tuple[int, bytes]], Optional[int]]:
    """Validate and decode a UF2 file into ``([(addr, bytes)], family_id)``."""
    if len(data) == 0 or len(data) % 512 != 0:
        raise ValueError(f"UF2 length {len(data)} is not a non-zero multiple of 512")
    total_blocks = len(data) // 512
    blocks: List[Tuple[int, bytes]] = []
    fam: Optional[int] = None
    for i in range(total_blocks):
        blk = data[i * 512: (i + 1) * 512]
        m0, m1, flags, addr, psz, bno, nblk, extra = struct.unpack_from("<IIIIIIII", blk, 0)
        mend = struct.unpack_from("<I", blk, 508)[0]
        if m0 != UF2_MAGIC_START0 or m1 != UF2_MAGIC_START1 or mend != UF2_MAGIC_END:
            raise ValueError(f"UF2 block {i}: invalid magic values")
        if bno != i or nblk != total_blocks:
            raise ValueError(f"UF2 block {i}: sequence {bno}/{nblk} mismatch (expected {i}/{total_blocks})")
        if psz > 476:
            raise ValueError(f"UF2 block {i}: payload size {psz} > 476")
        if flags & UF2_FLAG_FAMILY_ID:
            fam = extra
        blocks.append((addr, blk[32: 32 + psz]))
    return blocks, fam


# ---------------------------------------------------------------------------
# Intel HEX
# ---------------------------------------------------------------------------


def _ihex_line(rec_type: int, addr16: int, data: bytes) -> str:
    raw = bytes([len(data), (addr16 >> 8) & 0xFF, addr16 & 0xFF, rec_type]) + data
    csum = (-sum(raw)) & 0xFF
    return ":" + raw.hex().upper() + f"{csum:02X}"


def encode_ihex(
    segments: List[Tuple[int, bytes]],
    line_bytes: int = 16,
    start_linear_addr: Optional[int] = None,
) -> str:
    lines: List[str] = []
    cur_hi = -1
    for base, data in sorted(segments, key=lambda x: x[0]):
        off = 0
        while off < len(data):
            addr = base + off
            hi = (addr >> 16) & 0xFFFF
            lo = addr & 0xFFFF
            if hi != cur_hi:
                lines.append(_ihex_line(0x04, 0, struct.pack(">H", hi)))
                cur_hi = hi
            take = min(line_bytes, len(data) - off, 0x10000 - lo)
            lines.append(_ihex_line(0x00, lo, data[off: off + take]))
            off += take
    if start_linear_addr is not None:
        lines.append(_ihex_line(0x05, 0, struct.pack(">I", start_linear_addr & 0xFFFFFFFF)))
    lines.append(_ihex_line(0x01, 0, b""))
    return "\n".join(lines) + "\n"


def decode_ihex(text: str) -> Tuple[List[Tuple[int, bytes]], Optional[int]]:
    hi_base = 0
    start_addr: Optional[int] = None
    chunks: List[Tuple[int, bytes]] = []
    eof = False
    for lineno, raw_line in enumerate(text.splitlines(), 1):
        line = raw_line.strip()
        if not line:
            continue
        if not line.startswith(":"):
            raise ValueError(f"Intel HEX line {lineno}: missing ':'")
        raw = bytes.fromhex(line[1:])
        if len(raw) < 5 or (sum(raw) & 0xFF) != 0:
            raise ValueError(f"Intel HEX line {lineno}: bad length or checksum")
        count, addr16, rtype = raw[0], (raw[1] << 8) | raw[2], raw[3]
        payload = raw[4:-1]
        if len(payload) != count:
            raise ValueError(f"Intel HEX line {lineno}: byte count mismatch")
        if rtype == 0x00:
            chunks.append((hi_base + addr16, payload))
        elif rtype == 0x01:
            eof = True
            break
        elif rtype == 0x02:
            hi_base = struct.unpack(">H", payload)[0] << 4
        elif rtype == 0x04:
            hi_base = struct.unpack(">H", payload)[0] << 16
        elif rtype == 0x05:
            start_addr = struct.unpack(">I", payload)[0]
    if not eof:
        raise ValueError("Intel HEX missing EOF (:00000001FF) record")
    # Merge contiguous chunks
    chunks.sort(key=lambda c: c[0])
    merged: List[Tuple[int, bytes]] = []
    for addr, data in chunks:
        if merged and merged[-1][0] + len(merged[-1][1]) == addr:
            prev_a, prev_d = merged[-1]
            merged[-1] = (prev_a, prev_d + data)
        else:
            merged.append((addr, data))
    return merged, start_addr


# ---------------------------------------------------------------------------
# USB DFU 1.1 suffix & CRC
# ---------------------------------------------------------------------------


def dfu_crc32(data: bytes) -> int:
    """USB DFU 1.1 CRC-32 (IEEE 802.3 without final bit-inversion)."""
    return zlib.crc32(data) ^ 0xFFFFFFFF


def append_dfu_suffix(
    data: bytes,
    vid: int = 0xFFFF,
    pid: int = 0xFFFF,
    bcd_device: int = 0xFFFF,
) -> bytes:
    head = data + struct.pack("<HHHH3sB", bcd_device, pid, vid, 0x0100, b"UFD", 16)
    return head + struct.pack("<I", dfu_crc32(head))


def verify_dfu_suffix(data: bytes) -> List[str]:
    probs: List[str] = []
    if len(data) < 16:
        return ["DFU file shorter than 16-byte suffix"]
    suf = data[-16:]
    _bcd_dev, _pid, _vid, _bcd_dfu, sig, blen, stored_crc = struct.unpack("<HHHH3sBI", suf)
    if sig != b"UFD" or blen != 16:
        probs.append("DFU suffix missing 'UFD' signature or length 16")
        return probs
    calc = dfu_crc32(data[:-4])
    if calc != stored_crc:
        probs.append(f"DFU CRC mismatch: stored 0x{stored_crc:08X}, computed 0x{calc:08X}")
    return probs


# ---------------------------------------------------------------------------
# Structured NVS / Config binary blob
# ---------------------------------------------------------------------------


def pack_kv_blob(entries: Dict[str, object], magic: bytes = b"FCFG") -> bytes:
    """
    Pack a deterministic binary key-value config block with a CRC-32 trailer:
    magic(4) + version(u16=1) + count(u16) + entries... + crc32(u32).
    Entry: klen(u8) + type(u8: 1=u32, 2=str, 3=bytes) + vlen(u16) + key + val.
    """
    if len(magic) != 4:
        raise ValueError("magic must be 4 bytes")
    body = bytearray(struct.pack("<4sHH", magic, 1, len(entries)))
    for k, v in sorted(entries.items()):
        kb = k.encode("utf-8")
        if isinstance(v, bool):
            vb = struct.pack("<I", 1 if v else 0)
            vtype = 1
        elif isinstance(v, int):
            vb = struct.pack("<I", v & 0xFFFFFFFF)
            vtype = 1
        elif isinstance(v, (bytes, bytearray)):
            vb = bytes(v)
            vtype = 3
        else:
            vb = str(v).encode("utf-8")
            vtype = 2
        body.extend(struct.pack("<BBH", len(kb), vtype, len(vb)))
        body.extend(kb)
        body.extend(vb)
    crc = zlib.crc32(body) & 0xFFFFFFFF
    body.extend(struct.pack("<I", crc))
    return bytes(body)
