"""
flashtoml.littlefs — LittleFS v2 On-Disk Filesystem Writer & Verifier
======================================================================
Generates and parses LittleFS v2.0/v2.1 flash filesystem images in pure
Python without ``mklittlefs`` or FUSE:

* Root & subdirectory metadata block pairs (``mdir``) with 32-bit revision
  counters, XOR-chained 32-bit tags, and exact IEEE CRC-32 checksums
* Inline small files (``LFS_TYPE_INLINESTRUCT``)
* Multi-block CTZ skip-list files (``LFS_TYPE_CTZSTRUCT``)
* Byte-level image parser & integrity verifier (``read_littlefs_image``)
"""

from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

LFS_VERSION = 0x00020001
LFS_NAME_MAX = 255
LFS_FILE_MAX = 0x7FFFFFFF
LFS_ATTR_MAX = 1022

LFS_TYPE_REG = 0x001
LFS_TYPE_DIR = 0x002
LFS_TYPE_SUPERBLOCK = 0x0FF
LFS_TYPE_DIRSTRUCT = 0x200
LFS_TYPE_INLINESTRUCT = 0x201
LFS_TYPE_CTZSTRUCT = 0x202
LFS_TYPE_CRC = 0x500
LFS_TYPE_TAIL = 0x600
LFS_TYPE_HARDTAIL = 0x601

_LFS_RTABLE = (
    0x00000000, 0x1DB71064, 0x3B6E20C8, 0x26D930AC,
    0x76DC4190, 0x6B6B51F4, 0x4DB26158, 0x5005713C,
    0xEDB88320, 0xF00F9344, 0xD6D6A3E8, 0xCB61B38C,
    0x9B64C2B0, 0x86D3D2D4, 0xA00AE278, 0xBDBDF21C,
)


def lfs_crc32(data: bytes, crc: int = 0xFFFFFFFF) -> int:
    """Exact LittleFS ``lfs_crc`` implementation (IEEE polynomial, no final XOR)."""
    for b in data:
        crc = ((crc >> 4) ^ _LFS_RTABLE[(crc ^ (b & 0x0F)) & 0x0F]) & 0xFFFFFFFF
        crc = ((crc >> 4) ^ _LFS_RTABLE[(crc ^ (b >> 4)) & 0x0F]) & 0xFFFFFFFF
    return crc


def _mktag(typ: int, id_: int, size: int) -> int:
    return ((typ & 0x7FF) << 20) | ((id_ & 0x3FF) << 10) | (size & 0x3FF)


def _ctz_skip_count(idx: int) -> int:
    if idx <= 0:
        return 0
    return (idx & -idx).bit_length()  # ctz(idx) + 1


@dataclass
class LittleFsSuperblock:
    version: int
    block_size: int
    block_count: int
    name_max: int
    file_max: int
    attr_max: int


@dataclass
class LittleFsInfo:
    superblock: LittleFsSuperblock
    files: Dict[str, bytes] = field(default_factory=dict)
    dirs: List[str] = field(default_factory=list)


@dataclass
class _DirNode:
    name: str
    subdirs: Dict[str, "_DirNode"] = field(default_factory=dict)
    files: Dict[str, bytes] = field(default_factory=dict)
    pair: Tuple[int, int] = (0, 1)


def _pack_mdir_block(
    block_size: int,
    rev: int,
    entries: List[Tuple[int, int, int, bytes]],
    tail: Tuple[int, int] = (0xFFFFFFFF, 0xFFFFFFFF),
) -> bytes:
    """Pack one metadata block with ``rev``, XOR-encoded tags, tail, and CRC."""
    buf = bytearray(struct.pack("<I", rev))
    prev_tag = 0xFFFFFFFF
    for typ, id_, size, payload in entries:
        tag = _mktag(typ, id_, size)
        buf.extend(struct.pack(">I", tag ^ prev_tag))
        buf.extend(payload)
        prev_tag = tag
    if tail != (0xFFFFFFFF, 0xFFFFFFFF):
        ttag = _mktag(LFS_TYPE_HARDTAIL, 0x3FF, 8)
        buf.extend(struct.pack(">I", ttag ^ prev_tag))
        buf.extend(struct.pack("<II", *tail))
        prev_tag = ttag
    ctag = _mktag(LFS_TYPE_CRC, 0x3FF, 4)
    buf.extend(struct.pack(">I", ctag ^ prev_tag))
    crc = lfs_crc32(bytes(buf), 0xFFFFFFFF)
    buf.extend(struct.pack("<I", crc))
    if len(buf) > block_size:
        raise ValueError(f"LittleFS metadata block overflow ({len(buf)} > {block_size} bytes)")
    return bytes(buf) + b"\xFF" * (block_size - len(buf))


def _write_ctz_file(
    data: bytes,
    block_size: int,
    alloc_block,
    blocks_out: Dict[int, bytes],
) -> int:
    """Write *data* as a LittleFS CTZ skip-list; returns head block index."""
    allocated: List[int] = []
    pos = 0
    idx = 0
    while pos < len(data) or idx == 0:
        blk_no = alloc_block()
        allocated.append(blk_no)
        skips = _ctz_skip_count(idx)
        hdr = bytearray()
        for s in range(skips):
            target_idx = idx - (1 << s)
            hdr.extend(struct.pack("<I", allocated[target_idx]))
        cap = block_size - len(hdr)
        if cap <= 0:
            raise ValueError("LittleFS block_size too small for CTZ pointers")
        chunk = data[pos: pos + cap]
        pos += len(chunk)
        blocks_out[blk_no] = bytes(hdr) + chunk + b"\xFF" * (block_size - len(hdr) - len(chunk))
        idx += 1
        if pos >= len(data):
            break
    return allocated[-1]


def build_littlefs_image(
    files: Dict[str, bytes],
    block_size: int = 4096,
    block_count: Optional[int] = None,
    inline_max: Optional[int] = None,
) -> bytes:
    """
    Create a LittleFS v2 image containing ``{posix_path: bytes}``.
    """
    if block_size < 128 or (block_size & (block_size - 1)) != 0:
        raise ValueError(f"block_size must be a power of 2 >= 128, got {block_size}")
    max_inline = inline_max if inline_max is not None else min(LFS_ATTR_MAX, block_size // 4)

    root = _DirNode("/")
    for path, content in sorted(files.items()):
        parts = path.replace("\\", "/").strip("/").split("/")
        if not parts or parts == [""]:
            raise ValueError(f"Empty LittleFS path: {path!r}")
        for comp in parts:
            if not comp or comp in (".", ".."):
                raise ValueError(f"Invalid LittleFS path component {comp!r} in {path!r}")
        cur = root
        for comp in parts[:-1]:
            if comp in cur.files:
                raise ValueError(f"LittleFS path conflict: {comp!r} is both a file and a directory")
            cur = cur.subdirs.setdefault(comp, _DirNode(comp))
        leaf = parts[-1]
        if leaf in cur.subdirs:
            raise ValueError(f"LittleFS path conflict: {leaf!r} is both a directory and a file")
        cur.files[leaf] = bytes(content)

    all_dirs: List[_DirNode] = []

    def collect(d: _DirNode) -> None:
        all_dirs.append(d)
        for name in sorted(d.subdirs):
            collect(d.subdirs[name])

    collect(root)

    # Reserve block pairs (0, 1) for root and pairs for subdirectories
    next_blk = 2
    for d in all_dirs[1:]:
        d.pair = (next_blk, next_blk + 1)
        next_blk += 2

    ctz_blocks: Dict[int, bytes] = {}

    def alloc_blk() -> int:
        nonlocal next_blk
        b = next_blk
        next_blk += 1
        return b

    # Build metadata entries for each directory
    dir_blocks: Dict[int, bytes] = {}
    root_entries: List[Tuple[int, int, int, bytes]] = []
    root_tail: Tuple[int, int] = (0xFFFFFFFF, 0xFFFFFFFF)
    for idx_d, d in enumerate(all_dirs):
        entries: List[Tuple[int, int, int, bytes]] = []
        id_counter = 0
        if d is root:
            sb = struct.pack(
                "<IIIIII",
                LFS_VERSION,
                block_size,
                0,  # patched once total block_count is finalised
                LFS_NAME_MAX,
                LFS_FILE_MAX,
                LFS_ATTR_MAX,
            )
            entries.append((LFS_TYPE_SUPERBLOCK, 0, 8, b"littlefs"))
            entries.append((LFS_TYPE_INLINESTRUCT, 0, len(sb), sb))
            id_counter = 1

        for name in sorted(d.subdirs):
            sub = d.subdirs[name]
            nb = name.encode("utf-8")
            if len(nb) > LFS_NAME_MAX:
                raise ValueError(f"Filename exceeds LFS_NAME_MAX (255): {name}")
            entries.append((LFS_TYPE_DIR, id_counter, len(nb), nb))
            entries.append((LFS_TYPE_DIRSTRUCT, id_counter, 8, struct.pack("<II", *sub.pair)))
            id_counter += 1

        for name in sorted(d.files):
            payload = d.files[name]
            nb = name.encode("utf-8")
            if len(nb) > LFS_NAME_MAX:
                raise ValueError(f"Filename exceeds LFS_NAME_MAX (255): {name}")
            entries.append((LFS_TYPE_REG, id_counter, len(nb), nb))
            if len(payload) <= max_inline:
                entries.append((LFS_TYPE_INLINESTRUCT, id_counter, len(payload), payload))
            else:
                head_blk = _write_ctz_file(payload, block_size, alloc_blk, ctz_blocks)
                entries.append((LFS_TYPE_CTZSTRUCT, id_counter, 8, struct.pack("<II", head_blk, len(payload))))
            id_counter += 1

        tail = all_dirs[idx_d + 1].pair if idx_d + 1 < len(all_dirs) else (0xFFFFFFFF, 0xFFFFFFFF)
        if d is root:
            root_entries = entries
            root_tail = tail
        else:
            dir_blocks[d.pair[0]] = _pack_mdir_block(block_size, 1, entries, tail=tail)
            dir_blocks[d.pair[1]] = b"\xFF" * block_size

    total_blocks = block_count if block_count is not None else max(4, next_blk + 2)
    if total_blocks < next_blk:
        raise ValueError(
            f"LittleFS partition too small: needs at least {next_blk} blocks ({next_blk * block_size} B), "
            f"got {total_blocks} blocks"
        )

    # Patch final total_blocks into root superblock and pack root mdir
    sb_final = struct.pack(
        "<IIIIII",
        LFS_VERSION,
        block_size,
        total_blocks,
        LFS_NAME_MAX,
        LFS_FILE_MAX,
        LFS_ATTR_MAX,
    )
    root_entries[1] = (LFS_TYPE_INLINESTRUCT, 0, len(sb_final), sb_final)
    dir_blocks[0] = _pack_mdir_block(block_size, 1, root_entries, tail=root_tail)
    dir_blocks[1] = b"\xFF" * block_size

    img = bytearray(b"\xFF" * (total_blocks * block_size))
    for bno, blk in dir_blocks.items():
        img[bno * block_size: (bno + 1) * block_size] = blk
    for bno, blk in ctz_blocks.items():
        img[bno * block_size: (bno + 1) * block_size] = blk
    return bytes(img)


def build_littlefs_from_dir(host_dir: str, block_size: int = 4096, block_count: Optional[int] = None) -> bytes:
    files: Dict[str, bytes] = {}
    base = os.path.normpath(host_dir)
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames.sort()
        for fn in sorted(filenames):
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, base).replace("\\", "/")
            with open(full, "rb") as fh:
                files["/" + rel] = fh.read()
    return build_littlefs_image(files, block_size=block_size, block_count=block_count)


# ---------------------------------------------------------------------------
# Reader & Verifier
# ---------------------------------------------------------------------------


def _parse_mdir_block(
    blk: bytes,
) -> Tuple[int, List[Tuple[int, int, bytes]], Optional[Tuple[int, int]]]:
    if len(blk) < 4:
        raise ValueError("LittleFS metadata block shorter than 4 bytes")
    rev = struct.unpack_from("<I", blk, 0)[0]
    if rev == 0xFFFFFFFF:
        raise ValueError("erased metadata block")
    pos = 4
    prev_tag = 0xFFFFFFFF
    tags: List[Tuple[int, int, bytes]] = []
    soft_tail: Optional[Tuple[int, int]] = None
    last_commit_crc_ok = False
    pending_tags: List[Tuple[int, int, bytes]] = []
    commit_start = 0

    while pos + 4 <= len(blk):
        raw_xor = struct.unpack_from(">I", blk, pos)[0]
        tag = raw_xor ^ prev_tag
        if raw_xor == 0xFFFFFFFF or (tag & 0x80000000):
            break
        typ = (tag >> 20) & 0x7FF
        id_ = (tag >> 10) & 0x3FF
        size = tag & 0x3FF
        pos += 4
        if pos + size > len(blk):
            break
        payload = blk[pos: pos + size]
        if (typ & 0x7FE) == LFS_TYPE_CRC:
            if size != 4:
                raise ValueError("invalid LittleFS CRC tag size")
            calc = lfs_crc32(blk[commit_start:pos], 0xFFFFFFFF)
            stored = struct.unpack("<I", payload)[0]
            if calc != stored:
                raise ValueError(f"LittleFS CRC mismatch: stored 0x{stored:08X} != computed 0x{calc:08X}")
            tags.extend(pending_tags)
            pending_tags.clear()
            last_commit_crc_ok = True
            pos += size
            prev_tag = tag
            commit_start = pos
            continue
        pos += size
        prev_tag = tag
        if typ == LFS_TYPE_TAIL and size == 8:
            soft_tail = struct.unpack("<II", payload)
        elif typ == LFS_TYPE_HARDTAIL and size == 8:
            # Global metadata thread link (not part of this directory's contents)
            pass
        else:
            pending_tags.append((typ, id_, payload))

    if not last_commit_crc_ok:
        raise ValueError("no valid CRC commit found in metadata block")
    return rev, tags, soft_tail


def _read_ctz_file(img: bytes, block_size: int, block_count: int, head_blk: int, file_size: int) -> bytes:
    if file_size == 0:
        return b""
    pos = 0
    idx = 0
    while pos < file_size:
        skips = _ctz_skip_count(idx)
        cap = block_size - skips * 4
        if cap <= 0:
            raise ValueError("LittleFS block_size too small for CTZ file")
        pos += cap
        idx += 1
    nblocks = idx

    chain: List[int] = [0] * nblocks
    cur = head_blk
    for i in range(nblocks - 1, -1, -1):
        if cur >= block_count or cur * block_size + block_size > len(img):
            raise ValueError(f"CTZ block {cur} out of bounds")
        chain[i] = cur
        if i == 0:
            break
        blk = img[cur * block_size: (cur + 1) * block_size]
        skips = _ctz_skip_count(i)
        if skips == 0:
            raise ValueError(f"CTZ block index {i} missing pointers")
        ptrs = struct.unpack_from(f"<{skips}I", blk, 0)
        cur = ptrs[0]

    for i in range(1, nblocks):
        skips = _ctz_skip_count(i)
        blk = img[chain[i] * block_size: (chain[i] + 1) * block_size]
        ptrs = struct.unpack_from(f"<{skips}I", blk, 0)
        for s, p in enumerate(ptrs):
            expected = chain[i - (1 << s)]
            if p != expected:
                raise ValueError(f"CTZ skip pointer mismatch at block {i}[{s}]: {p} != {expected}")

    out = bytearray()
    for i, bno in enumerate(chain):
        skips = _ctz_skip_count(i)
        blk = img[bno * block_size: (bno + 1) * block_size]
        out.extend(blk[skips * 4:])
    return bytes(out[:file_size])


def _detect_littlefs_block_size(img: bytes) -> Optional[int]:
    """Probe block 0 (or fallback common block sizes) to discover superblock ``block_size``."""
    try:
        _rev, tags, _tail = _parse_mdir_block(img[: min(len(img), 65536)])
        by_id: Dict[int, Dict[int, bytes]] = {}
        for typ, id_, payload in tags:
            by_id.setdefault(id_, {})[typ] = payload
        sb_entry = by_id.get(0, {})
        if sb_entry.get(LFS_TYPE_SUPERBLOCK) == b"littlefs" and len(sb_entry.get(LFS_TYPE_INLINESTRUCT, b"")) == 24:
            _ver, bs, _bcnt, _nmax, _fmax, _amax = struct.unpack("<IIIIII", sb_entry[LFS_TYPE_INLINESTRUCT])
            if bs >= 128 and (bs & (bs - 1)) == 0:
                return bs
    except ValueError:
        pass
    # Block 0 might be erased while block 1 holds the active superblock
    for candidate in (4096, 2048, 1024, 512, 256, 8192, 128):
        if len(img) >= candidate * 2:
            try:
                _rev, tags, _tail = _parse_mdir_block(img[candidate: candidate * 2])
                by_id = {}
                for typ, id_, payload in tags:
                    by_id.setdefault(id_, {})[typ] = payload
                sb_entry = by_id.get(0, {})
                if sb_entry.get(LFS_TYPE_SUPERBLOCK) == b"littlefs" and len(sb_entry.get(LFS_TYPE_INLINESTRUCT, b"")) == 24:
                    _ver, bs, _bcnt, _nmax, _fmax, _amax = struct.unpack("<IIIIII", sb_entry[LFS_TYPE_INLINESTRUCT])
                    if bs == candidate:
                        return bs
            except ValueError:
                continue
    return None


def read_littlefs_image(img: bytes, block_size: Optional[int] = None) -> LittleFsInfo:
    """Parse and verify a LittleFS v2 image, auto-detecting *block_size* if omitted."""
    if len(img) < 256:
        raise ValueError("LittleFS image too small")
    bs_use = block_size if block_size is not None else _detect_littlefs_block_size(img)
    if bs_use is None:
        raise ValueError("Missing LittleFS superblock in root metadata pair")
    if bs_use < 128 or (bs_use & (bs_use - 1)) != 0:
        raise ValueError(f"Invalid LittleFS block_size {bs_use}")
    if len(img) < bs_use * 2:
        raise ValueError("LittleFS image shorter than 2 metadata blocks")

    def read_pair(pair: Tuple[int, int]) -> Tuple[int, List[Tuple[int, int, bytes]], Optional[Tuple[int, int]]]:
        best = None
        last_err: Optional[Exception] = None
        for bno in pair:
            if bno == 0xFFFFFFFF or (bno + 1) * bs_use > len(img):
                continue
            blk = img[bno * bs_use: (bno + 1) * bs_use]
            try:
                parsed = _parse_mdir_block(blk)
                if best is None or parsed[0] > best[0]:
                    best = parsed
            except ValueError as exc:
                last_err = exc
        if best is None:
            raise ValueError(f"Invalid LittleFS metadata pair {pair}: {last_err}")
        return best

    _rev, root_tags, _tail = read_pair((0, 1))
    by_id: Dict[int, Dict[int, bytes]] = {}
    for typ, id_, payload in root_tags:
        by_id.setdefault(id_, {})[typ] = payload
    sb_entry = by_id.get(0, {})
    if sb_entry.get(LFS_TYPE_SUPERBLOCK) != b"littlefs" or LFS_TYPE_INLINESTRUCT not in sb_entry:
        raise ValueError("Missing LittleFS superblock in root metadata pair")
    sb_raw = sb_entry[LFS_TYPE_INLINESTRUCT]
    if len(sb_raw) != 24:
        raise ValueError(f"Invalid LittleFS superblock length {len(sb_raw)} (expected 24)")
    ver, bs, bcnt, nmax, fmax, amax = struct.unpack("<IIIIII", sb_raw)
    if bs != bs_use:
        raise ValueError(f"LittleFS superblock block_size {bs} != expected {bs_use}")
    if (ver >> 16) != 2:
        raise ValueError(f"Unsupported LittleFS major version {ver >> 16} (expected 2)")
    if len(img) != bs * bcnt:
        raise ValueError(f"LittleFS image size {len(img)} != superblock size {bs}*{bcnt}={bs * bcnt}")
    sb = LittleFsSuperblock(ver, bs, bcnt, nmax, fmax, amax)
    info = LittleFsInfo(superblock=sb, dirs=["/"])
    visited_pairs: Set[Tuple[int, int]] = set()

    def walk_dir(prefix: str, start_pair: Tuple[int, int]) -> None:
        cur_pair: Optional[Tuple[int, int]] = start_pair
        while cur_pair is not None and cur_pair != (0xFFFFFFFF, 0xFFFFFFFF):
            if cur_pair in visited_pairs:
                raise ValueError(f"LittleFS directory cycle at pair {cur_pair}")
            if max(cur_pair) >= bcnt:
                raise ValueError(f"LittleFS directory pair {cur_pair} exceeds block_count {bcnt}")
            visited_pairs.add(cur_pair)
            _r, dtags, soft_tail = read_pair(cur_pair)
            entries: Dict[int, Dict[int, bytes]] = {}
            for typ, id_, payload in dtags:
                entries.setdefault(id_, {})[typ] = payload
            for id_ in sorted(entries):
                if cur_pair == (0, 1) and id_ == 0:
                    continue
                item = entries[id_]
                if LFS_TYPE_DIR in item and LFS_TYPE_DIRSTRUCT in item:
                    if len(item[LFS_TYPE_DIRSTRUCT]) != 8:
                        raise ValueError(f"Invalid LittleFS dirstruct length in {prefix}")
                    name = item[LFS_TYPE_DIR].decode("utf-8")
                    sub_pair = struct.unpack("<II", item[LFS_TYPE_DIRSTRUCT])
                    sub_path = prefix.rstrip("/") + "/" + name
                    info.dirs.append(sub_path)
                    walk_dir(sub_path, sub_pair)
                elif LFS_TYPE_REG in item:
                    name = item[LFS_TYPE_REG].decode("utf-8")
                    fpath = prefix.rstrip("/") + "/" + name
                    if LFS_TYPE_INLINESTRUCT in item:
                        info.files[fpath] = item[LFS_TYPE_INLINESTRUCT]
                    elif LFS_TYPE_CTZSTRUCT in item:
                        if len(item[LFS_TYPE_CTZSTRUCT]) != 8:
                            raise ValueError(f"Invalid LittleFS ctzstruct length for {fpath}")
                        head_blk, fsize = struct.unpack("<II", item[LFS_TYPE_CTZSTRUCT])
                        info.files[fpath] = _read_ctz_file(img, bs, bcnt, head_blk, fsize)
            cur_pair = soft_tail

    walk_dir("/", (0, 1))
    return info
