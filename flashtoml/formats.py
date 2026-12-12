"""
flashtoml.formats — UF2, Intel HEX, USB DFU 1.1, CRC & Config Blobs
===================================================================
Pure-Python encoders, decoders, and verifiers for common embedded flashing
containers and metadata structures.
"""

from __future__ import annotations

import struct
import zlib
from typing import Any, Dict, List, Optional, Tuple

UF2_MAGIC_START0 = 0x0A324655
UF2_MAGIC_START1 = 0x9E5D5157
UF2_MAGIC_END = 0x0AB16F30
UF2_FLAG_NOT_MAIN_FLASH = 0x00000001
UF2_FLAG_FILE_CONTAINER = 0x00001000
UF2_FLAG_FAMILY_ID = 0x00002000
UF2_FLAG_MD5 = 0x00004000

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

_FAMILY_NAMES_BY_ID: Dict[int, str] = {v: k for k, v in FAMILIES.items()}


def family_name_for_id(family_id: Optional[int]) -> Optional[str]:
    if family_id is None:
        return None
    return _FAMILY_NAMES_BY_ID.get(family_id)


def resolve_family_id(family: str | int | None) -> Optional[int]:
    if family is None or family == "":
        return None
    if isinstance(family, bool):
        raise ValueError(f"Invalid UF2 family {family!r}")
    if isinstance(family, int):
        if not (0 <= family <= 0xFFFFFFFF):
            raise ValueError(f"UF2 family ID 0x{family:X} out of 32-bit range")
        return family
    low = family.strip().lower()
    if low in FAMILIES:
        return FAMILIES[low]
    if low.startswith("0x"):
        try:
            val = int(low, 16)
        except ValueError as exc:
            raise ValueError(f"Invalid hex UF2 family ID {family!r}") from exc
        if not (0 <= val <= 0xFFFFFFFF):
            raise ValueError(f"UF2 family ID {family!r} out of 32-bit range")
        return val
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
    if not chunks:
        raise ValueError("Cannot encode empty UF2 image (no non-empty segments)")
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
    seen_families: set[int] = set()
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
            seen_families.add(extra)
            fam = extra
        blocks.append((addr, blk[32: 32 + psz]))
    if len(seen_families) > 1:
        fams = ", ".join(f"0x{f:08X}" for f in sorted(seen_families))
        raise ValueError(f"UF2 mixes multiple family IDs: {fams}")
    return blocks, fam


def merge_uf2_blocks(blocks: List[Tuple[int, bytes]]) -> List[Tuple[int, bytes]]:
    """Coalesce contiguous UF2 ``(addr, bytes)`` blocks into address ranges."""
    merged: List[Tuple[int, bytes]] = []
    for addr, payload in sorted(blocks, key=lambda b: b[0]):
        if merged and merged[-1][0] + len(merged[-1][1]) == addr:
            prev_a, prev_d = merged[-1]
            merged[-1] = (prev_a, prev_d + payload)
        else:
            merged.append((addr, payload))
    return merged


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
    if not (1 <= line_bytes <= 255):
        raise ValueError("Intel HEX line_bytes must be in 1..255")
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
        try:
            raw = bytes.fromhex(line[1:])
        except ValueError as exc:
            raise ValueError(f"Intel HEX line {lineno}: invalid hex characters") from exc
        if len(raw) < 5 or (sum(raw) & 0xFF) != 0:
            raise ValueError(f"Intel HEX line {lineno}: bad length or checksum")
        count, addr16, rtype = raw[0], (raw[1] << 8) | raw[2], raw[3]
        payload = raw[4:-1]
        if len(payload) != count:
            raise ValueError(f"Intel HEX line {lineno}: byte count mismatch")
        if rtype == 0x00:
            chunks.append((hi_base + addr16, payload))
        elif rtype == 0x01:
            if len(payload) != 0:
                raise ValueError(f"Intel HEX line {lineno}: EOF record must have 0 data bytes")
            eof = True
            break
        elif rtype == 0x02:
            if len(payload) != 2:
                raise ValueError(f"Intel HEX line {lineno}: type 02 record must be 2 bytes")
            hi_base = struct.unpack(">H", payload)[0] << 4
        elif rtype == 0x03:
            if len(payload) != 4:
                raise ValueError(f"Intel HEX line {lineno}: type 03 record must be 4 bytes")
            cs, ip = struct.unpack(">HH", payload)
            start_addr = (cs << 4) + ip
        elif rtype == 0x04:
            if len(payload) != 2:
                raise ValueError(f"Intel HEX line {lineno}: type 04 record must be 2 bytes")
            hi_base = struct.unpack(">H", payload)[0] << 16
        elif rtype == 0x05:
            if len(payload) != 4:
                raise ValueError(f"Intel HEX line {lineno}: type 05 record must be 4 bytes")
            start_addr = struct.unpack(">I", payload)[0]
        else:
            raise ValueError(f"Intel HEX line {lineno}: unsupported record type 0x{rtype:02X}")
    if not eof:
        raise ValueError("Intel HEX missing EOF (:00000001FF) record")

    chunks.sort(key=lambda c: c[0])
    merged: List[Tuple[int, bytes]] = []
    for addr, data in chunks:
        if not data:
            continue
        if merged:
            prev_a, prev_d = merged[-1]
            prev_end = prev_a + len(prev_d)
            if addr < prev_end:
                raise ValueError(
                    f"Intel HEX overlapping data at 0x{addr:08X} (previous segment ended at 0x{prev_end:08X})"
                )
            if prev_end == addr:
                merged[-1] = (prev_a, prev_d + data)
                continue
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
    head = data + struct.pack("<HHHH3sB", bcd_device & 0xFFFF, pid & 0xFFFF, vid & 0xFFFF, 0x0100, b"UFD", 16)
    return head + struct.pack("<I", dfu_crc32(head))


def parse_dfu_suffix(data: bytes) -> Tuple[bytes, Dict[str, Any]]:
    """Validate and parse a USB DFU 1.1 suffix, returning ``(payload, metadata)``."""
    if len(data) < 16:
        raise ValueError("DFU file shorter than 16-byte suffix")
    suf = data[-16:]
    bcd_dev, pid, vid, bcd_dfu, sig, blen, stored_crc = struct.unpack("<HHHH3sBI", suf)
    if sig != b"UFD" or blen != 16:
        raise ValueError("DFU suffix missing 'UFD' signature or length 16")
    calc = dfu_crc32(data[:-4])
    if calc != stored_crc:
        raise ValueError(f"DFU CRC mismatch: stored 0x{stored_crc:08X}, computed 0x{calc:08X}")
    payload = data[:-16]
    meta = {
        "vid": vid,
        "pid": pid,
        "bcd_device": bcd_dev,
        "bcd_dfu": bcd_dfu,
        "payload_size": len(payload),
        "total_size": len(data),
        "crc32": stored_crc,
    }
    return payload, meta


def strip_dfu_suffix(data: bytes) -> bytes:
    payload, _ = parse_dfu_suffix(data)
    return payload


def verify_dfu_suffix(data: bytes) -> List[str]:
    probs: List[str] = []
    if len(data) < 16:
        return ["DFU file shorter than 16-byte suffix"]
    suf = data[-16:]
    _bcd_dev, _pid, _vid, bcd_dfu, sig, blen, stored_crc = struct.unpack("<HHHH3sBI", suf)
    if sig != b"UFD" or blen != 16:
        probs.append("DFU suffix missing 'UFD' signature or length 16")
        return probs
    if bcd_dfu not in (0x0100, 0x011A):
        probs.append(f"Unexpected DFU specification version 0x{bcd_dfu:04X}")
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
    if len(entries) > 0xFFFF:
        raise ValueError("KV blob supports at most 65535 entries")
    body = bytearray(struct.pack("<4sHH", magic, 1, len(entries)))
    for k, v in sorted(entries.items()):
        kb = k.encode("utf-8")
        if len(kb) > 0xFF:
            raise ValueError(f"KV key {k!r} exceeds 255 bytes")
        if isinstance(v, bool):
            vb = struct.pack("<I", 1 if v else 0)
            vtype = 1
        elif isinstance(v, int):
            if not (0 <= v <= 0xFFFFFFFF):
                raise ValueError(f"KV integer value for {k!r} ({v}) out of uint32 range")
            vb = struct.pack("<I", v)
            vtype = 1
        elif isinstance(v, (bytes, bytearray)):
            vb = bytes(v)
            vtype = 3
        else:
            vb = str(v).encode("utf-8")
            vtype = 2
        if len(vb) > 0xFFFF:
            raise ValueError(f"KV value for {k!r} exceeds 65535 bytes")
        body.extend(struct.pack("<BBH", len(kb), vtype, len(vb)))
        body.extend(kb)
        body.extend(vb)
    crc = zlib.crc32(body) & 0xFFFFFFFF
    body.extend(struct.pack("<I", crc))
    return bytes(body)


def unpack_kv_blob(data: bytes, expected_magic: Optional[bytes] = None) -> Tuple[bytes, Dict[str, Any]]:
    """Decode and CRC-verify a packed ``FCFG`` KV blob."""
    if len(data) < 12:
        raise ValueError("KV blob shorter than 12-byte header+trailer")
    magic, version, count = struct.unpack_from("<4sHH", data, 0)
    if expected_magic is not None and magic != expected_magic:
        raise ValueError(f"KV blob magic {magic!r} != expected {expected_magic!r}")
    if version != 1:
        raise ValueError(f"Unsupported KV blob version {version}")
    body = data[:-4]
    stored_crc = struct.unpack_from("<I", data, len(data) - 4)[0]
    calc_crc = zlib.crc32(body) & 0xFFFFFFFF
    if stored_crc != calc_crc:
        raise ValueError(f"KV blob CRC mismatch: stored 0x{stored_crc:08X}, computed 0x{calc_crc:08X}")

    pos = 8
    entries: Dict[str, Any] = {}
    for idx in range(count):
        if pos + 4 > len(body):
            raise ValueError(f"KV blob truncated at entry {idx}")
        klen, vtype, vlen = struct.unpack_from("<BBH", body, pos)
        pos += 4
        if pos + klen + vlen > len(body):
            raise ValueError(f"KV blob entry {idx} extends past end of payload")
        key = body[pos: pos + klen].decode("utf-8")
        pos += klen
        raw_val = body[pos: pos + vlen]
        pos += vlen
        if vtype == 1:
            if len(raw_val) != 4:
                raise ValueError(f"KV u32 entry {key!r} has invalid length {len(raw_val)}")
            val: Any = struct.unpack("<I", raw_val)[0]
        elif vtype == 2:
            val = raw_val.decode("utf-8")
        elif vtype == 3:
            val = raw_val
        else:
            raise ValueError(f"KV entry {key!r} has unknown type {vtype}")
        entries[key] = val
    if pos != len(body):
        raise ValueError(f"KV blob has {len(body) - pos} trailing bytes")
    return magic, entries
