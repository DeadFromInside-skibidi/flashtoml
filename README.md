<div align="center">

# ⚡ FlashTOML

### Declarative Embedded Firmware Partition, ELF, UF2, Intel HEX, DFU & LittleFS v2 Compiler

*One `firmware.toml` → merged `.bin`, `.uf2`, `.hex`, `.dfu`, LittleFS v2 / FAT12-16 partitions & `partitions.h` — pure Python, zero vendor SDKs*

[![CI](https://github.com/DeadFromInside-skibidi/flashtoml/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/flashtoml/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Embedded](https://img.shields.io/badge/Domain-Embedded%20Firmware-8957e5)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Plain-English Guide](#-plain-english-guide) · [Why FlashTOML?](#-why-flashtoml) · [Architecture](#-architecture-explained) · [Core Logic](#-core-logic-explained) · [How to Use](#-how-to-use) · [TOML Spec](#-firmwaretoml-reference) · [CI Recipe](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 🌍 Plain-English Guide

When you ship firmware for microcontrollers like an **RP2040**, **STM32**, **ESP32**, or **nRF52**, you rarely flash just one file. Usually, your chip's flash memory has several shelves stacked at exact addresses: a bootloader on shelf 0, your compiled code `.elf` on shelf 1, a tiny web-server filesystem (`LittleFS` or `FAT12`) on shelf 2, and a calibration/serial-number block on shelf 3. Normally, devs glue together five separate command-line tools (`objcopy`, `mklittlefs`, `uf2conv.py`, `srec_cat`, `dfu-suffix`) — and one mistyped hex address quietly corrupts the firmware.

**FlashTOML** replaces that fragile glue script with one clean **`firmware.toml`** blueprint. It extracts code straight out of `.elf` files, builds real `LittleFS v2` or `FAT12` filesystems, checks that nothing overlaps or misaligns an erase sector, patches length/CRC-32 headers, and writes `.bin`, `.uf2`, `.hex`, `.dfu`, and `partitions.h` in one deterministic pass.

---

## 💡 Why FlashTOML?

| Ad-Hoc Vendor Shell Scripts | FlashTOML |
|---|---|
| Silent partition overlaps or mis-aligned erase sectors | Strict pre-flight checks reject unaligned offsets, size overflows, and overlapping partitions |
| Requires GNU `arm-none-eabi-objcopy`, `mklittlefs`, FUSE & extra tools | Pure Python (`tomli` only on Python 3.10; zero dependencies on 3.11+) |
| C code `#define PART_ADDR` macros drift out of sync with scripts | Generates matching `partitions.h` (`PART_*_ADDR`, `_OFFSET`, `_SIZE`) automatically on every build |
| Guessing whether `.uf2`, `.hex`, `.dfu`, or LittleFS images are valid | Built-in `flashtoml verify` checks UF2 blocks, HEX checksums, DFU CRCs & LittleFS `lfs_crc` metadata pairs |

---

## 🏗️ Architecture Explained

```mermaid
flowchart LR
    TOML["firmware.toml"] --> BLD["flashtoml.builder<br/>Alignment &amp; Overlap Guards"]
    ELF["app.elf<br/>(flashtoml.elf PT_LOAD)"] --> BLD
    LFS["data/ → flashtoml.littlefs<br/>LittleFS v2 mdir + CTZ"] --> BLD
    FAT["msc/ → flashtoml.fat12<br/>FAT12 / FAT16 Image"] --> BLD
    KV["entries → flashtoml.formats<br/>FCFG KV + CRC-32"] --> BLD
    BLD --> PATCH["In-Place Size &amp; CRC-32 Header Patch"]
    PATCH --> EMIT["Merged .bin · .uf2 · .hex · .dfu · partitions.h"]
    EMIT -->|flashtoml verify| VER["Format &amp; CRC Integrity Verifier"]
```

| Module | Responsibility |
|---|---|
| `flashtoml/elf.py` | Pure-Python ELF32 / ELF64 `PT_LOAD` physical-address (`p_paddr`) segment extractor |
| `flashtoml/littlefs.py` | LittleFS v2.1 image builder & verifier (`mdir` pairs, XOR tag chains, `lfs_crc`, inline & CTZ skip-list files) |
| `flashtoml/fat12.py` | Compact FAT12/FAT16 flash volume builder with VFAT LFN entries from host dirs or inline TOML |
| `flashtoml/formats.py` | `.uf2` codec (16 built-in Microsoft family IDs), Intel `.hex`, USB DFU 1.1 suffix (`UFD` + CRC-32), and `FCFG` KV blobs |
| `flashtoml/builder.py` | Declarative `firmware.toml` compiler, overlap/alignment guards, header CRC-32 patching, and `partitions.h` generator |
| `flashtoml/__main__.py` | CLI entrypoint (`init`, `build`, `inspect`, `verify`, `families`) |

---

## ⚙️ Core Logic Explained

1. **ELF `PT_LOAD` Physical Placement (`flashtoml.elf`)**: Parses ELF32/ELF64 program headers (`e_phoff`) looking for `PT_LOAD` segments (`p_filesz > 0`), mapping each segment by physical load address (`p_paddr - base_addr`) rather than virtual address, matching `objcopy -O binary`.
2. **LittleFS v2 Metadata Pairs & CTZ Skip-Lists (`flashtoml.littlefs`)**: Small files fit inline inside metadata blocks (`LFS_TYPE_INLINESTRUCT`), while multi-block files are linked via backward power-of-two CTZ skip pointers (`ctz(n) + 1` pointers per block `n >= 1`). Metadata tags are XOR-chained and checksummed using exact IEEE `lfs_crc32` (seed `0xFFFFFFFF`, no final XOR inversion) so `read_littlefs_image()` and target MCUs verify every byte identically.
3. **Header Patching & Overlap Guards (`flashtoml.builder`)**: Every `[[partitions]]` entry checks `offset % erase_size == 0`, partition size fits payload, and interval intersection checks against neighbors. If `patch_size_offset` or `patch_crc32_offset` is set, little-endian `uint32` size and `zlib.crc32` are stamped directly into the image before serializing `.bin`, `.uf2`, `.hex`, and `.dfu`.

> [!NOTE]
> Use `flashtoml families` to view all 16 built-in Microsoft UF2 family IDs (`rp2040`, `rp2350-arm-s`, `rp2350-riscv`, `stm32f4`, `stm32h7`, `esp32s3`, `nrf52`, `samd21`, `samd51`, etc.).

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/flashtoml

# 1. Scaffold a starter firmware project
flashtoml init myboard

# 2. Compile unified flash outputs + C partitions.h
flashtoml build myboard\firmware.toml

# 3. Inspect & verify generated firmware containers
flashtoml inspect myboard\output\myboard.uf2
flashtoml verify myboard\output\myboard.uf2
flashtoml verify myboard\output\myboard.dfu
```

*(If `flashtoml` is not on Windows `PATH`, run `python -m flashtoml ...` instead.)*

<details>
<summary>📋 Sample Build &amp; Verify Output</summary>

```text
✓ Built 2 partition(s) (SHA-256: acce2275bce5177c…)
  0x10000000..0x10001000  config           [kv] 46 B
  0x10001000..0x10011000  lfs_data         [littlefs] 65,536 B
  → bin      myboard\output\myboard.bin
  → uf2      myboard\output\myboard.uf2
  → hex      myboard\output\myboard.hex
  → dfu      myboard\output\myboard.dfu
  → c_header myboard\output\partitions.h
✓ valid UF2 (257 blocks)
✓ valid Intel HEX (2 segment(s))
✓ valid USB DFU 1.1 image (69,648 B)
```

</details>

---

## 📝 `firmware.toml` Reference

```toml
name = "SensorNode"

[flash]
base       = "0x08000000"   # Flash base address
size       = "1MiB"         # Total flash size (B / K / KiB / M / MiB / 0x...)
erase_size = 4096           # Erase sector alignment check
fill       = 0xFF           # Unprogrammed flash fill byte
pad_full   = false          # Set true to pad merged .bin to full flash.size

[uf2]
family       = "stm32f4"    # Built-in name or 0x... hex family ID
payload_size = 256          # Data bytes per 512B UF2 block (1..476)

[dfu]
vid = 0x0483
pid = 0xDF11

[output]
dir      = "output"
formats  = ["bin", "uf2", "hex", "dfu"]
c_header = true             # Emits output/partitions.h

[[partitions]]
name               = "app"
type               = "elf"          # elf | bin | hex | littlefs | fat | kv | fill
source             = "build/firmware.elf"
offset             = "0x00000000"   # Or absolute addr = "0x08000000"
size               = "256KiB"
patch_size_offset  = 0x1C           # Patch little-endian u32 length
patch_crc32_offset = 0x20           # Patch little-endian u32 CRC-32

[[partitions]]
name       = "fs"
type       = "littlefs"
offset     = "0x00040000"
size       = "128KiB"
block_size = 4096
source_dir = "data/"                # Or [partitions.files] inline table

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

## 🤖 GitHub Actions CI Recipe

```yaml
- name: Build & verify unified firmware artifacts
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/flashtoml
    flashtoml build firmware.toml
    flashtoml verify output/sensornode.uf2
```

---

## 🛠️ Troubleshooting & FAQ

<details>
<summary><strong>Can I include inline config strings or files without creating folders on disk?</strong></summary>

Yes — both `littlefs` and `fat` partition types support `[partitions.files]` inline maps, and `kv` supports `[partitions.entries]` integers/strings packed into a CRC-32-protected `FCFG` binary blob.

</details>

<details>
<summary><strong>Limitations</strong></summary>

- Vendor-specific ROM secure-boot signatures (e.g., RSA/ECDSA trailers beyond generic `patch_size_offset` / `patch_crc32_offset`) are outside scope unless passed via pre-signed `.bin` partition inputs.
- LittleFS v2 images are verified offline by FlashTOML's byte-level `read_littlefs_image()`; test-flash on your target MCU bootloader during hardware bring-up.

</details>

---

## 🧪 Development & Testing

```powershell
git clone https://github.com/DeadFromInside-skibidi/flashtoml
cd flashtoml
pip install -e .
python -m unittest discover -s tests -v
```

## 📄 License

[MIT](LICENSE)
