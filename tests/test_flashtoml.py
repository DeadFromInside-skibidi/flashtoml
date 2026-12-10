"""Offline test suite for flashtoml."""

from __future__ import annotations

import os
import shutil
import struct
import tempfile
import unittest
import zlib

from flashtoml.builder import build_firmware
from flashtoml.elf import parse_elf_bytes
from flashtoml.fat12 import build_fat_partition
from flashtoml.formats import (
    FAMILIES,
    append_dfu_suffix,
    decode_ihex,
    decode_uf2,
    encode_ihex,
    encode_uf2,
    pack_kv_blob,
    verify_dfu_suffix,
)
from flashtoml.littlefs import build_littlefs_image, lfs_crc32, read_littlefs_image


def _make_elf32(paddr: int, entry: int, payload: bytes) -> bytes:
    phoff = 52
    data_off = 52 + 32
    hdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01" + bytes(9),
        2, 40, 1, entry, phoff, 0, 0, 52, 32, 1, 0, 0, 0,
    )
    ph = struct.pack("<IIIIIIII", 1, data_off, paddr, paddr, len(payload), len(payload) + 64, 5, 4)
    return hdr + ph + payload


class TestFlashToml(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="flashtoml_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_elf32_extraction(self):
        code = b"\x00\x20\x00\x20\x09\x00\x00\x08" + os.urandom(200)
        elf = _make_elf32(0x08000000, 0x08000009, code)
        img = parse_elf_bytes(elf)
        self.assertEqual(img.entry_point, 0x08000009)
        flat = img.to_flat_binary(0x08000000)
        self.assertEqual(flat, code)

    def test_littlefs_inline_and_large_ctz_roundtrip(self):
        # Test exact LittleFS CRC identity vs zlib
        sample = b"hello-littlefs"
        self.assertEqual(lfs_crc32(sample, 0xFFFFFFFF), (zlib.crc32(sample) ^ 0xFFFFFFFF) & 0xFFFFFFFF)

        # Include nested directories, inline files, and a >5-block file (forces CTZ skip pointers up to ctz=2)
        large = os.urandom(24000)
        files = {
            "/boot.txt": b"ok\n",
            "/cfg/net.json": b'{"dhcp":true}\n',
            "/assets/blob.bin": large,
        }
        img = build_littlefs_image(files, block_size=4096, block_count=32)
        self.assertEqual(len(img), 32 * 4096)
        info = read_littlefs_image(img, block_size=4096)
        self.assertEqual(info.superblock.block_count, 32)
        self.assertEqual(info.files["/boot.txt"], b"ok\n")
        self.assertEqual(info.files["/cfg/net.json"], b'{"dhcp":true}\n')
        self.assertEqual(info.files["/assets/blob.bin"], large)

    def test_uf2_ihex_dfu_and_fat12(self):
        seg = [(0x10000000, os.urandom(700))]
        uf2 = encode_uf2(seg, family_id=FAMILIES["rp2040"])
        blocks, fam = decode_uf2(uf2)
        self.assertEqual(fam, FAMILIES["rp2040"])
        self.assertEqual(b"".join(d for _, d in blocks), seg[0][1])

        hx = encode_ihex(seg, start_linear_addr=0x10000001)
        segs2, ep = decode_ihex(hx)
        self.assertEqual(segs2, seg)
        self.assertEqual(ep, 0x10000001)

        dfu = append_dfu_suffix(seg[0][1], vid=0x0483, pid=0xDF11)
        self.assertEqual(verify_dfu_suffix(dfu), [])
        # Corrupting a byte fails DFU CRC check
        bad = bytearray(dfu)
        bad[0] ^= 0xFF
        self.assertTrue(verify_dfu_suffix(bytes(bad)))

        fat = build_fat_partition({"/README.TXT": b"hello"}, total_size=128 * 1024, label="RP2040")
        self.assertEqual(fat[510:512], b"\x55\xaa")
        self.assertEqual(fat[54:62], b"FAT12   ")

    def test_full_declarative_build_and_overlap_guard(self):
        elf_path = os.path.join(self.tmp, "app.elf")
        app_bytes = bytearray(64)
        app_bytes[0:4] = b"APP0"
        with open(elf_path, "wb") as fh:
            fh.write(_make_elf32(0x10000000, 0x10000021, bytes(app_bytes)))

        manifest = os.path.join(self.tmp, "firmware.toml")
        with open(manifest, "w", encoding="utf-8") as fh:
            fh.write(f"""
name = "DemoMCU"

[flash]
base = "0x10000000"
size = "256KiB"
erase_size = 4096

[uf2]
family = "rp2040"

[output]
dir = "{os.path.join(self.tmp, 'out').replace(os.sep, '/')}"
formats = ["bin", "uf2", "hex", "dfu"]

[[partitions]]
name = "app"
type = "elf"
source = "{elf_path.replace(os.sep, '/')}"
offset = "0x00000000"
size = "16KiB"
patch_size_offset = 16
patch_crc32_offset = 20

[[partitions]]
name = "lfs"
type = "littlefs"
offset = "0x00004000"
size = "64KiB"
[partitions.files]
"ver.txt" = "1.0.0"

[[partitions]]
name = "cfg"
type = "kv"
offset = "0x00014000"
size = "4KiB"
[partitions.entries]
rev = 3
""")
        res = build_firmware(manifest)
        self.assertEqual(len(res.partitions), 3)
        self.assertTrue(os.path.isfile(res.outputs["c_header"]))
        with open(res.outputs["dfu"], "rb") as fh:
            self.assertEqual(verify_dfu_suffix(fh.read()), [])
        with open(res.outputs["uf2"], "rb") as fh:
            blocks, fam = decode_uf2(fh.read())
        self.assertEqual(fam, FAMILIES["rp2040"])
        self.assertTrue(blocks)
        # Verify patched size & CRC32 in app partition
        with open(res.outputs["bin"], "rb") as fh:
            bin_raw = fh.read()
        p_size, p_crc = struct.unpack_from("<II", bin_raw, 16)
        self.assertEqual(p_size, 16384)
        app_slice = bytearray(bin_raw[:16384])
        struct.pack_into("<I", app_slice, 20, 0)
        self.assertEqual(p_crc, zlib.crc32(app_slice) & 0xFFFFFFFF)
        # Verify LittleFS partition extracted from merged bin
        lfs_info = read_littlefs_image(bin_raw[0x4000:0x14000], block_size=4096)
        self.assertEqual(lfs_info.files["/ver.txt"], b"1.0.0")
        # Verify kv blob magic
        kv = pack_kv_blob({"a": 1})
        self.assertTrue(kv.startswith(b"FCFG"))

        # Overlap must raise ValueError
        bad_toml = os.path.join(self.tmp, "bad.toml")
        with open(bad_toml, "w", encoding="utf-8") as fh:
            fh.write("""
name = "Bad"
[flash]
size = "64KiB"
[[partitions]]
name = "a"
type = "fill"
offset = 0
size = "8KiB"
[[partitions]]
name = "b"
type = "fill"
offset = 4096
size = "8KiB"
""")
        with self.assertRaises(ValueError):
            build_firmware(bad_toml)


if __name__ == "__main__":
    unittest.main()
