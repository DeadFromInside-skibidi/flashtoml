"""
flashtoml — Declarative Embedded Firmware Image Compiler
========================================================
"""

__version__ = "0.1.0"

from .builder import BuildResult, build_firmware
from .elf import ElfError, ElfImage, parse_elf
from .formats import FAMILIES, decode_ihex, decode_uf2, encode_ihex, encode_uf2
from .littlefs import build_littlefs_image, read_littlefs_image

__all__ = [
    "BuildResult",
    "build_firmware",
    "ElfError",
    "ElfImage",
    "parse_elf",
    "FAMILIES",
    "encode_uf2",
    "decode_uf2",
    "encode_ihex",
    "decode_ihex",
    "build_littlefs_image",
    "read_littlefs_image",
]
