"""Offline test suite for flashtoml."""

from __future__ import annotations

import io
import json
import os
import shutil
import struct
import tempfile
import unittest
import zlib
from contextlib import redirect_stdout

from flashtoml.__main__ import main as cli_main
from flashtoml.builder import build_firmware, parse_size
from flashtoml.elf import ElfError, parse_elf_bytes
from flashtoml.fat12 import build_fat_partition, read_fat_partition, verify_fat_partition
from flashtoml.formats import (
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
from flashtoml.inspector import convert_firmware, detect_kind, extract_target, inspect_target, verify_target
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


def _make_elf64(paddr: int, entry: int, payload: bytes) -> bytes:
    phoff = 64
    data_off = 64 + 56
    hdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + bytes(9),
        2, 243, 1, entry, phoff, 0, 0, 64, 56, 1, 0, 0, 0,
    )
    ph = struct.pack("<IIQQQQQQ", 1, 5, data_off, paddr, paddr, len(payload), len(payload), 8)
    return hdr + ph + payload


class TestFlashToml(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="flashtoml_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_elf32_and_elf64_extraction_and_validation(self):
        code = b"\x00\x20\x00\x20\x09\x00\x00\x08" + os.urandom(200)
        elf = _make_elf32(0x08000000, 0x08000009, code)
        img = parse_elf_bytes(elf)
        self.assertEqual(img.entry_point, 0x08000009)
        self.assertEqual(img.machine_name, "ARM")
        self.assertEqual(img.to_flat_binary(0x08000000), code)

        elf64 = _make_elf64(0x80000000, 0x80000000, b"\x13\x00\x00\x00" * 8)
        img64 = parse_elf_bytes(elf64)
        self.assertTrue(img64.is_64bit)
        self.assertEqual(img64.machine_name, "RISC-V")
        self.assertEqual(len(img64.to_flat_binary(0x80000000)), 32)

        # Bad phentsz must fail cleanly with ElfError
        bad = bytearray(elf)
        struct.pack_into("<H", bad, 42, 8)
        with self.assertRaises(ElfError):
            parse_elf_bytes(bytes(bad))

        # Overlapping PT_LOAD segments must raise ElfError
        hdr = struct.pack(
            "<16sHHIIIIIHHHHHH",
            b"\x7fELF\x01\x01\x01" + bytes(9),
            2, 40, 1, 0x08000000, 52, 0, 0, 52, 32, 2, 0, 0, 0,
        )
        data_off = 52 + 64
        ph0 = struct.pack("<IIIIIIII", 1, data_off, 0x08000000, 0x08000000, 16, 16, 5, 4)
        ph1 = struct.pack("<IIIIIIII", 1, data_off, 0x08000008, 0x08000008, 16, 16, 5, 4)
        ov_img = parse_elf_bytes(hdr + ph0 + ph1 + b"A" * 16)
        with self.assertRaises(ElfError):
            ov_img.to_flat_binary(0x08000000)

    def test_littlefs_inline_ctz_and_autodetect_block_size(self):
        sample = b"hello-littlefs"
        self.assertEqual(lfs_crc32(sample, 0xFFFFFFFF), (zlib.crc32(sample) ^ 0xFFFFFFFF) & 0xFFFFFFFF)

        large = os.urandom(24000)
        files = {
            "/boot.txt": b"ok\n",
            "/cfg/net.json": b'{"dhcp":true}\n',
            "/assets/blob.bin": large,
        }
        img = build_littlefs_image(files, block_size=4096, block_count=32)
        self.assertEqual(len(img), 32 * 4096)
        info = read_littlefs_image(img)  # auto-detect block_size
        self.assertEqual(info.superblock.block_size, 4096)
        self.assertEqual(info.superblock.block_count, 32)
        self.assertEqual(info.files["/boot.txt"], b"ok\n")
        self.assertEqual(info.files["/cfg/net.json"], b'{"dhcp":true}\n')
        self.assertEqual(info.files["/assets/blob.bin"], large)

        # Non-4096 block_size (512 B) auto-detection
        img512 = build_littlefs_image({"/a/b.txt": b"tiny"}, block_size=512, block_count=16)
        info512 = read_littlefs_image(img512)
        self.assertEqual(info512.superblock.block_size, 512)
        self.assertEqual(info512.files["/a/b.txt"], b"tiny")

        # Tampering metadata triggers CRC mismatch
        bad512 = bytearray(img512)
        bad512[10] ^= 0xFF
        with self.assertRaises(ValueError):
            read_littlefs_image(bytes(bad512))

        # Traversal & file/dir conflict rejection
        with self.assertRaises(ValueError):
            build_littlefs_image({"../escape.txt": b"x"})
        with self.assertRaises(ValueError):
            build_littlefs_image({"/a": b"file", "/a/b": b"sub"})

    def test_fat12_and_fat16_roundtrip_multicluster_dir_and_verification(self):
        files = {
            "/README.TXT": b"hello",
            "/nested/Long File Name.json": b'{"ok":1}\n',
        }
        # 24 long-named files inside one subdir forces multi-cluster directory (> 1 sector/cluster)
        for idx in range(24):
            files[f"/many/long_sensor_config_{idx:02d}.json"] = f'{{"id":{idx}}}'.encode("utf-8")

        fat = build_fat_partition(files, total_size=128 * 1024, label="RP2040")
        self.assertEqual(fat[510:512], b"\x55\xaa")
        self.assertEqual(fat[54:62], b"FAT12   ")

        info = read_fat_partition(fat)
        self.assertEqual(info.fat_bits, 12)
        self.assertEqual(info.label, "RP2040")
        self.assertEqual(info.problems, [])
        self.assertEqual(info.files["/README.TXT"], b"hello")
        self.assertEqual(info.files["/nested/Long File Name.json"], b'{"ok":1}\n')
        self.assertEqual(info.files["/many/long_sensor_config_23.json"], b'{"id":23}')

        # FAT16 sizing check (> 4084 clusters)
        fat16 = build_fat_partition({"/a.bin": b"1234"}, total_size=4 * 1024 * 1024, label="BIGFLASH")
        info16 = read_fat_partition(fat16)
        self.assertEqual(info16.fat_bits, 16)
        self.assertEqual(info16.files["/a.bin"], b"1234")

        # Corrupt FAT2 copy must be flagged by verify_fat_partition
        fat_secs = struct.unpack_from("<H", fat, 22)[0]
        bad_fat = bytearray(fat)
        bad_fat[512 * (1 + fat_secs)] ^= 0xFF
        probs = verify_fat_partition(bytes(bad_fat))
        self.assertTrue(any("FAT copy #2" in p for p in probs))

        # Traversal & case-insensitive collision rejection
        with self.assertRaises(ValueError):
            build_fat_partition({"../bad.txt": b"1"}, total_size=64 * 1024)
        with self.assertRaises(ValueError):
            build_fat_partition({"/Foo.txt": b"1", "/FOO.TXT": b"2"}, total_size=64 * 1024)

    def test_uf2_ihex_dfu_and_kv_roundtrip_and_guards(self):
        seg = [(0x10000000, os.urandom(700))]
        uf2 = encode_uf2(seg, family_id=FAMILIES["rp2040"])
        blocks, fam = decode_uf2(uf2)
        self.assertEqual(fam, FAMILIES["rp2040"])
        self.assertEqual(b"".join(d for _, d in blocks), seg[0][1])

        # Mixed family IDs inside one UF2 must fail
        uf2_a = encode_uf2([(0x10000000, b"AAAA")], family_id=FAMILIES["rp2040"])
        uf2_b = bytearray(encode_uf2([(0x10000100, b"BBBB")], family_id=FAMILIES["stm32f4"]))
        # Patch block seq 1/2 across concatenated blocks to trigger mixed-family guard
        blk0 = bytearray(uf2_a)
        blk1 = bytearray(uf2_b)
        struct.pack_into("<II", blk0, 20, 0, 2)
        struct.pack_into("<II", blk1, 20, 1, 2)
        with self.assertRaises(ValueError):
            decode_uf2(bytes(blk0 + blk1))

        with self.assertRaises(ValueError):
            resolve_family_id("0x1FFFFFFFF")

        hx = encode_ihex(seg, start_linear_addr=0x10000001)
        segs2, ep = decode_ihex(hx)
        self.assertEqual(segs2, seg)
        self.assertEqual(ep, 0x10000001)

        # Overlapping Intel HEX records must be rejected
        ov_hex = ":02000000AABB45\n:02000100CCDD53\n:00000001FF\n"
        with self.assertRaises(ValueError):
            decode_ihex(ov_hex)

        dfu = append_dfu_suffix(seg[0][1], vid=0x0483, pid=0xDF11, bcd_device=0x0102)
        self.assertEqual(verify_dfu_suffix(dfu), [])
        payload, meta = parse_dfu_suffix(dfu)
        self.assertEqual(payload, seg[0][1])
        self.assertEqual((meta["vid"], meta["pid"], meta["bcd_device"]), (0x0483, 0xDF11, 0x0102))
        self.assertEqual(strip_dfu_suffix(dfu), seg[0][1])

        bad = bytearray(dfu)
        bad[0] ^= 0xFF
        self.assertTrue(verify_dfu_suffix(bytes(bad)))

        kv = pack_kv_blob({"rev": 3, "board": "pico", "raw": b"\x01\x02"})
        self.assertTrue(kv.startswith(b"FCFG"))
        magic, decoded_kv = unpack_kv_blob(kv, expected_magic=b"FCFG")
        self.assertEqual(magic, b"FCFG")
        self.assertEqual(decoded_kv, {"rev": 3, "board": "pico", "raw": b"\x01\x02"})
        bad_kv = bytearray(kv)
        bad_kv[-1] ^= 0xFF
        with self.assertRaises(ValueError):
            unpack_kv_blob(bytes(bad_kv))

    def test_full_declarative_build_dryrun_and_guards(self):
        self.assertEqual(parse_size("64KiB"), 65536)
        self.assertEqual(parse_size("0x1000"), 4096)
        with self.assertRaises(ValueError):
            parse_size("64foo")
        with self.assertRaises(ValueError):
            parse_size(-1)

        elf_path = os.path.join(self.tmp, "app.elf")
        app_bytes = bytearray(64)
        app_bytes[0:4] = b"APP0"
        with open(elf_path, "wb") as fh:
            fh.write(_make_elf32(0x10000000, 0x10000021, bytes(app_bytes)))

        out_dir = os.path.join(self.tmp, "out")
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
dir = "{out_dir.replace(os.sep, '/')}"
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
        # Dry run must compute plan without creating output dir
        plan = build_firmware(manifest, dry_run=True)
        self.assertTrue(plan.dry_run)
        self.assertFalse(os.path.exists(out_dir))
        self.assertEqual(plan.used_bytes, 16384 + 65536 + 4096)

        res = build_firmware(manifest)
        self.assertEqual(len(res.partitions), 3)
        self.assertEqual(res.sha256, plan.sha256)
        self.assertTrue(os.path.isfile(res.outputs["c_header"]))
        with open(res.outputs["c_header"], "r", encoding="utf-8") as fh:
            hdr = fh.read()
        self.assertIn("FLASH_ERASE_SIZE", hdr)
        self.assertIn("PART_APP_END", hdr)

        with open(res.outputs["dfu"], "rb") as fh:
            self.assertEqual(verify_dfu_suffix(fh.read()), [])
        with open(res.outputs["uf2"], "rb") as fh:
            blocks, fam = decode_uf2(fh.read())
        self.assertEqual(fam, FAMILIES["rp2040"])
        self.assertTrue(blocks)
        with open(res.outputs["bin"], "rb") as fh:
            bin_raw = fh.read()
        p_size, p_crc = struct.unpack_from("<II", bin_raw, 16)
        self.assertEqual(p_size, 16384)
        app_slice = bytearray(bin_raw[:16384])
        struct.pack_into("<I", app_slice, 20, 0)
        self.assertEqual(p_crc, zlib.crc32(app_slice) & 0xFFFFFFFF)
        lfs_info = read_littlefs_image(bin_raw[0x4000:0x14000], block_size=4096)
        self.assertEqual(lfs_info.files["/ver.txt"], b"1.0.0")

        # Overlap & out-of-bounds patch guards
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

        bad_patch = os.path.join(self.tmp, "bad_patch.toml")
        with open(bad_patch, "w", encoding="utf-8") as fh:
            fh.write("""
name = "BadPatch"
[flash]
size = "64KiB"
[[partitions]]
name = "a"
type = "fill"
offset = 0
size = "4KiB"
patch_size_offset = 4094
""")
        with self.assertRaises(ValueError):
            build_firmware(bad_patch)

    def test_inspector_extract_convert_and_cli(self):
        elf_path = os.path.join(self.tmp, "fw.elf")
        code = b"\x01\x02\x03\x04" * 16
        with open(elf_path, "wb") as fh:
            fh.write(_make_elf32(0x10000000, 0x10000001, code))

        uf2_path = os.path.join(self.tmp, "fw.uf2")
        conv = convert_firmware(elf_path, uf2_path, family="rp2040")
        self.assertEqual(conv["output_format"], "uf2")
        self.assertEqual(detect_kind(uf2_path), "uf2")

        hex_path = os.path.join(self.tmp, "fw.hex")
        convert_firmware(uf2_path, hex_path)
        self.assertEqual(detect_kind(hex_path), "ihex")

        dfu_path = os.path.join(self.tmp, "fw.dfu")
        convert_firmware(hex_path, dfu_path, vid=0x0483, pid=0xDF11)
        self.assertEqual(detect_kind(dfu_path), "dfu")

        # LittleFS image with 512 B blocks + extraction
        lfs_path = os.path.join(self.tmp, "fs.lfs")
        with open(lfs_path, "wb") as fh:
            fh.write(build_littlefs_image({"/cfg/app.json": b'{"k":1}'}, block_size=512, block_count=16))
        self.assertEqual(detect_kind(lfs_path), "littlefs")
        ins = inspect_target(lfs_path)
        self.assertEqual(ins["block_size"], 512)

        ext_dir = os.path.join(self.tmp, "extracted")
        extract_target(lfs_path, ext_dir)
        with open(os.path.join(ext_dir, "cfg", "app.json"), "rb") as fh:
            self.assertEqual(fh.read(), b'{"k":1}')

        # CLI multi-target verify --json
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["verify", elf_path, uf2_path, hex_path, dfu_path, lfs_path, "--json"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(len(parsed["results"]), 5)

        # DFU wrapping an FCFG-prefixed binary must still be detected as DFU, not FCFG
        fcfg_dfu = os.path.join(self.tmp, "fcfg.dfu")
        with open(fcfg_dfu, "wb") as fh:
            fh.write(append_dfu_suffix(pack_kv_blob({"k": 1}) + b"\xff" * 64, vid=0x1209, pid=0x0001))
        self.assertEqual(detect_kind(fcfg_dfu), "dfu")
        self.assertTrue(verify_target(fcfg_dfu)["ok"])

        # Corrupt DFU fails verify with exit code 1
        bad_dfu = os.path.join(self.tmp, "bad.dfu")
        with open(dfu_path, "rb") as fh:
            raw = bytearray(fh.read())
        raw[0] ^= 0xFF
        with open(bad_dfu, "wb") as fh:
            fh.write(raw)
        self.assertFalse(verify_target(bad_dfu)["ok"])
        with redirect_stdout(io.StringIO()):
            rc_bad = cli_main(["verify", bad_dfu, "--json"])
        self.assertEqual(rc_bad, 1)

    def test_gui_import(self):
        import flashtoml.gui as gui_mod

        self.assertTrue(callable(gui_mod.launch_gui))


if __name__ == "__main__":
    unittest.main()
