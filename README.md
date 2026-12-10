<div align="center">

# ⚡ FlashTOML

### Declarative Embedded Firmware Partition, ELF, UF2, Intel HEX, DFU & LittleFS v2 Compiler

*One `firmware.toml` → merged `.bin`, `.uf2`, `.hex`, `.dfu`, LittleFS v2 / FAT12-16 partitions & `partitions.h` — pure Python, zero vendor SDKs*

[![CI](https://github.com/DeadFromInside-skibidi/flashtoml/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/flashtoml/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Platform: Windows | Linux | macOS](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-0078D6)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

</div>

---

## 💡 What Problem Does FlashTOML Solve?

Embedded developers building for RP2040/RP2350, STM32, ESP32, nRF52, or SAMD boards routinely stitch together fragile shell scripts calling `arm-none-eabi-objcopy`, `mklittlefs`, `uf2conv.py`, `srec_cat`, and `dfu-suffix` just to combine a bootloader, an application ELF, a web-asset LittleFS filesystem, and a factory config blob into one flashable image.

**FlashTOML** replaces that toolchain glue with a single version-controlled `firmware.toml` manifest and a pure-Python compiler + structural verifier.

### 🎯 Who Is FlashTOML For?
- **Firmware & IoT engineers** producing unified factory flash images (`bootloader + app + config + filesystem`).
- **CI/CD build pipelines** emitting `.uf2`, `.hex`, `.dfu`, `.bin`, and C address header (`partitions.h`) without installing GNU binutils, FUSE, or `mklittlefs`.
- **Manufacturing & test rigs** stamping deterministic per-unit NVS/config blobs and patching CRC-32 / image-length headers automatically.

---

## ✨ Key Capabilities

| Area | How FlashTOML Handles It |
|---|---|
| 📐 **Layout & Overlap Guards** | Validates every partition against erase-block alignment (`erase_size`), allocated `size`, `flash.size`, and neighboring partitions before emitting bytes. |
| 🧬 **ELF32 / ELF64 `PT_LOAD` Extractor** | Extracts loadable program segments directly at `p_paddr` and records entry points — no `objcopy` required. |
| 📂 **Pure-Python LittleFS v2 & FAT12/16** | Writes valid **LittleFS v2** metadata pairs (`mdir` + 32-bit `lfs_crc`) with inline small files and CTZ skip-list large files, or **FAT12/16** MSC volumes, directly from host folders or inline TOML entries. |
| 🔌 **Multi-Format Firmware Outputs** | Emits merged `.bin`, **UF2** (with 16 built-in Microsoft family IDs or custom hex IDs), **Intel HEX** (extended linear + start linear address), **USB DFU 1.1** (`UFD` trailer + CRC-32), and C macros in `partitions.h`. |
| 🔐 **KV Blobs & Header Patching** | Generates CRC-32-verified key/value config blobs (`kv`) and patches `patch_size_offset` and `patch_crc32_offset` in place inside bootloader/application images. |
| 🧪 **Built-in Structural Verifier** | `flashtoml verify` checks UF2 block numbering/magic, Intel HEX record checksums, DFU 1.1 suffix CRCs, and LittleFS v2 metadata block CRCs & CTZ trees. |

---

## ⚡ Quick Start

### 1. Install

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/flashtoml
```

*(Python 3.10+; uses `tomli` automatically on Python 3.10 and stdlib `tomllib` on Python 3.11+.)*

> 💡 If `flashtoml` isn't recognized on Windows, your Python `Scripts` folder is not on `PATH`; run `python -m flashtoml` instead.

### 2. Scaffold, Compile & Verify

```powershell
flashtoml init myboard
flashtoml build myboard\firmware.toml
flashtoml inspect myboard\output\myboard.uf2
flashtoml verify myboard\output\myboard.uf2
```

---

## 📖 CLI Reference

| Command | Purpose |
|---|---|
| `flashtoml init <dir>` | Generate a starter `<dir>/firmware.toml` with KV config & LittleFS examples |
| `flashtoml build <manifest.toml>` | Compile all `[[partitions]]`, run overlap/alignment/header-patch steps, and write selected formats + `partitions.h` |
| `flashtoml inspect <image>` | Inspect a `.uf2`, `.hex`, `.dfu`, or LittleFS v2 `.bin` image (segments, addresses, file listing) |
| `flashtoml verify <image>` | Verify checksums, magic numbers, block counts, and CRCs (exits with code `1` on corruption) |
| `flashtoml families` | Print all built-in Microsoft UF2 family IDs (`rp2040`, `rp2350-*`, `stm32*`, `esp32*`, `nrf52`, `samd21`, `samd51`) |

---

## 📝 `firmware.toml` Reference

```toml
name = "SensorNode"

[flash]
base       = "0x08000000"   # Flash base address
size       = "1MiB"         # Total flash size (supports B, KiB/KB/K, MiB/MB/M, 0x...)
erase_size = 4096           # Minimum sector alignment check
fill       = 0xFF           # Unprogrammed flash fill byte (default 0xFF)
pad_full   = false          # Set true to pad merged .bin to full flash.size

[uf2]
family       = "stm32f4"    # Built-in name or 0x... hex family ID
payload_size = 256          # Bytes per 512-byte UF2 block (1..476)

[dfu]
vid = 0x0483
pid = 0xDF11

[output]
dir      = "output"
formats  = ["bin", "uf2", "hex", "dfu"]
c_header = true             # Emits output/partitions.h with PART_*_ADDR & SIZE macros

[[partitions]]
name               = "app"
type               = "elf"          # elf | bin | hex | littlefs | fat | kv | fill
source             = "build/firmware.elf"
offset             = "0x00000000"   # Or absolute addr = "0x08000000"
size               = "256KiB"
patch_size_offset  = 0x1C           # Optional little-endian u32 payload length offset
patch_crc32_offset = 0x20           # Optional little-endian u32 CRC-32 offset

[[partitions]]
name       = "fs"
type       = "littlefs"
offset     = "0x00040000"
size       = "128KiB"
block_size = 4096
source_dir = "data/"                # Or [partitions.files] for inline strings

[[partitions]]
name   = "factory"
type   = "kv"
offset = "0x00060000"
size   = "4KiB"
[partitions.entries]
hw_rev = 2
model  = "SN-100"
```

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/flashtoml
cd flashtoml
pip install -e .
python -m unittest discover -s tests -v
```

Tests verify ELF32 segment extraction, multi-block LittleFS v2 CTZ files + directory trees, FAT12/16 image formatting, UF2/Intel HEX/DFU suffix encoding & round-trip decoding, header CRC-32 patching, C header output, and partition overlap detection.

---

## ⚠️ Limitations

- Target-specific signed secure-boot containers (such as vendor ROM RSA signatures or ESP-IDF v5 app-descriptor SHA256 footers beyond generic `patch_crc32_offset` / `patch_size_offset`) are outside scope unless expressed via custom pre-signed `.bin` inputs.
- LittleFS v2 images are verified by FlashTOML's own byte-level `read_littlefs_image()` implementation; test flashing onto your target MCU bootloader during board bring-up.

---

## 📄 License

[MIT](LICENSE)
