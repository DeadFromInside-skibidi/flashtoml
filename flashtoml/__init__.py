"""
flashtoml — Declarative Embedded Firmware Image Compiler
========================================================
"""

from __future__ import annotations

__version__ = "0.2.0"

from .builder import BuildResult, PartitionLayout, build_firmware, parse_size
from .elf import ElfError, ElfImage, ElfSegment, parse_elf, parse_elf_bytes
from .fat12 import FatInfo, build_fat_from_dir, build_fat_partition, read_fat_partition, verify_fat_partition
from .formats import (
    FAMILIES,
    append_dfu_suffix,
    decode_ihex,
    decode_uf2,
    encode_ihex,
    encode_uf2,
    pack_kv_blob,
    parse_dfu_suffix,
    resolve_family_id,
    strip_dfu_suffix,
    unpack_kv_blob,
    verify_dfu_suffix,
)
from .inspector import convert_firmware, detect_kind, extract_target, inspect_target, verify_target
from .littlefs import LittleFsInfo, LittleFsSuperblock, build_littlefs_from_dir, build_littlefs_image, read_littlefs_image

__all__ = [
    "__version__",
    "BuildResult",
    "PartitionLayout",
    "build_firmware",
    "parse_size",
    "ElfError",
    "ElfImage",
    "ElfSegment",
    "parse_elf",
    "parse_elf_bytes",
    "FatInfo",
    "build_fat_partition",
    "build_fat_from_dir",
    "read_fat_partition",
    "verify_fat_partition",
    "FAMILIES",
    "resolve_family_id",
    "encode_uf2",
    "decode_uf2",
    "encode_ihex",
    "decode_ihex",
    "append_dfu_suffix",
    "parse_dfu_suffix",
    "strip_dfu_suffix",
    "verify_dfu_suffix",
    "pack_kv_blob",
    "unpack_kv_blob",
    "LittleFsInfo",
    "LittleFsSuperblock",
    "build_littlefs_image",
    "build_littlefs_from_dir",
    "read_littlefs_image",
    "detect_kind",
    "inspect_target",
    "verify_target",
    "extract_target",
    "convert_firmware",
]
