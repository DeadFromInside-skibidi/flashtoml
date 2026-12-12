<div align="center">

# ⚡ FlashTOML

### Declarative Embedded Firmware Partition, ELF, UF2, Intel HEX, DFU, FAT12 & LittleFS v2 Compiler

*One `firmware.toml` → merged `.bin`, `.uf2`, `.hex`, `.dfu`, LittleFS v2 / FAT12-16 partitions & `partitions.h` — pure Python, zero vendor SDKs*

[![CI](https://github.com/DeadFromInside-skibidi/flashtoml/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/flashtoml/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Embedded](https://img.shields.io/badge/Domain-Embedded%20Firmware-8957e5)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Plain-English Guide](#-plain-english-guide) · [Why FlashTOML?](#-why-flashtoml) · [Architecture](#-architecture-explained) · [Core Logic](#-core-logic-explained) · [How to Use](#-how-to-use) · [Desktop GUI](#-desktop-gui) · [TOML Spec](#-firmwaretoml-reference) · [CI Recipe](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 🌍 Plain-English Guide

When you ship firmware for microcontrollers like an **RP2040**, **STM32**, **ESP32**, or **nRF52**, you rarely flash just one file. Usually, your chip's flash memory has several shelves stacked at exact addresses: a bootloader on shelf 0, your compiled code `.elf` on shelf 1, a tiny web-server filesystem (`LittleFS` or `FAT12`) on shelf 2, and a calibration/serial-number block on shelf 3. Normally, devs glue together five separate command-line tools (`objcopy`, `mklittlefs`, `uf2conv.py`, `srec_cat`, `dfu-suffix`) — and one mistyped hex address quietly corrupts the firmware.

**FlashTOML** replaces that fragile glue script with one clean **`firmware.toml`** blueprint. It extracts code straight out of `.elf` files, builds and verifies real `LittleFS v2` or `FAT12/16` filesystems, checks that nothing overlaps or misaligns an erase sector, patches length/CRC-32 headers safely, and writes `.bin`, `.uf2`, `.hex`, `.dfu`, and `partitions.h` in one deterministic pass.

---

## 💡 Why FlashTOML?

| Ad-Hoc Vendor Shell Scripts | FlashTOML |
|---|---|
| Silent partition overlaps or mis-aligned erase sectors | Strict pre-flight checks reject unaligned offsets, size overflows, overlapping partitions, duplicate C macros & out-of-bounds header patches |
| Requires GNU `arm-none-eabi-objcopy`, `mklittlefs`, FUSE & extra tools | Pure Python (`tomli` only on Python 3.10; zero dependencies on 3.11+) |
| C code `#define PART_ADDR` macros drift out of sync with scripts | Generates matching `partitions.h` (`FLASH_ERASE_SIZE`, `PART_*_ADDR`, `_OFFSET`, `_SIZE`, `_END`) automatically on every build |
| Guessing whether `.uf2`, `.hex`, `.dfu`, `LittleFS`, or `FAT` images are valid | Built-in `flashtoml verify` auto-detects and verifies ELF, UF2, HEX, DFU, LittleFS (any block size), FAT12/16, FCFG & `firmware.toml` |

---

## 🏗️ Architecture Explained

```mermaid
flowchart LR
    TOML["firmware.toml"] --> BLD["flashtoml.builder<br/>Alignment &amp; Overlap Guards"]
    ELF["app.elf<br/>(flashtoml.elf PT_LOAD)"] --> BLD
    LFS["data/ → flashtoml.littlefs<br/>LittleFS v2 mdir + CTZ"] --> BLD
    FAT["msc/ → flashtoml.fat12<br/>FAT12 / FAT16 + VFAT LFN"] --> BLD
    KV["entries → flashtoml.formats<br/>FCFG KV + CRC-32"] --> BLD
    BLD --> PATCH["Bounds-Checked Size &amp; CRC-32 Patch"]
    PATCH --> EMIT["Merged .bin · .uf2 · .hex · .dfu · partitions.h"]
    EMIT -->|flashtoml inspect / verify / extract| INSP["flashtoml.inspector<br/>Auto-Detect, Verify &amp; Extract"]
```

| Module | Responsibility |
|---|---|
| `flashtoml/elf.py` | Pure-Python ELF32 / ELF64 `PT_LOAD` physical-address (`p_paddr`) extractor with overlap & header bounds checks |
| `flashtoml/littlefs.py` | LittleFS v2.1 builder & verifier (`mdir` pairs, soft-tail support, XOR tag chains, `lfs_crc`, auto-detected `block_size`, CTZ skip-lists) |
| `flashtoml/fat12.py` | FAT12/FAT16 flash volume builder & read-back verifier (multi-cluster subdirs, VFAT LFN checksums, FAT1/FAT2 & cluster-chain checks) |
| `flashtoml/formats.py` | `.uf2` codec (16 built-in Microsoft family IDs, single-family consistency), Intel `.hex` (`00`–`05`, overlap checks), USB DFU 1.1 (`UFD` + CRC-32), and `FCFG` KV codec |
| `flashtoml/builder.py` | Declarative `firmware.toml` compiler, `--dry-run` planner, overlap/alignment guards, header CRC-32 patching & `partitions.h` emitter |
| `flashtoml/inspector.py` | Magic-first artifact detector, `inspect_target`, `verify_target`, `extract_target`, and `convert_firmware` |
| `flashtoml/gui.py` | Windows-10-style Tkinter desktop GUI (`flashtoml gui` / `flashtoml-gui`) |
| `flashtoml/__main__.py` | CLI entrypoint (`init`, `build`, `inspect`, `verify`, `extract`, `convert`, `families`, `gui`) |

---

## ⚙️ Core Logic Explained

1. **ELF `PT_LOAD` Physical Placement (`flashtoml.elf`)**: Parses ELF32/ELF64 program headers (`e_phoff`, checking `e_phentsize` and EOF bounds) for `PT_LOAD` segments (`p_filesz > 0`), mapping each segment by physical load address (`p_paddr - base_addr`) and rejecting overlapping segments.
2. **LittleFS v2 Metadata Pairs & CTZ Skip-Lists (`flashtoml.littlefs`)**: Small files fit inline inside metadata blocks (`LFS_TYPE_INLINESTRUCT`), while multi-block files link via backward power-of-two CTZ skip pointers (`ctz(n) + 1` pointers per block `n >= 1`). `read_littlefs_image()` auto-detects `block_size` from the root superblock so 256/512/1024/2048/4096/8192-byte flash images verify without manual flags.
3. **FAT12/16 Multi-Cluster Directories & Read-Back (`flashtoml.fat12`)**: Pre-calculates VFAT LFN slot counts before cluster allocation so large subdirectories span multiple clusters cleanly, rejects case-insensitive name collisions and path traversal, and validates FAT copies, `.`/`..` links, LFN checksums, and cluster chains on read-back.
4. **Header Patching & Overlap Guards (`flashtoml.builder`)**: Every `[[partitions]]` entry checks `offset % erase_size == 0`, partition size fits payload, unique partition names/C symbols, and interval intersection against neighbors. `patch_size_offset` and `patch_crc32_offset` are bounds-checked before stamping `uint32` length and `zlib.crc32`.

> [!NOTE]
> Use `flashtoml families` to view all 16 built-in Microsoft UF2 family IDs (`rp2040`, `rp2350-arm-s`, `rp2350-riscv`, `stm32f4`, `stm32h7`, `esp32s3`, `nrf52`, `samd21`, `samd51`, etc.).

---

## 🚀 How to Use

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/flashtoml

# 1. Scaffold a starter firmware project
flashtoml init myboard

# 2. Validate layout without writing files, then compile unified outputs
flashtoml build myboard\firmware.toml --dry-run
flashtoml build myboard\firmware.toml

# 3. Auto-detect, inspect & verify one or more generated artifacts
flashtoml inspect myboard\output\myboard.uf2
flashtoml verify myboard\output\myboard.uf2 myboard\output\myboard.hex myboard\output\myboard.dfu --json

# 4. Convert standalone images or extract filesystem / payload contents
flashtoml convert build\app.elf -o build\app.uf2 --family rp2040
flashtoml extract myboard\output\myboard.dfu -o extracted\
```

*(If `flashtoml` is not on Windows `PATH`, run `python -m flashtoml ...` instead.)*

### CLI Commands

| Command | Purpose | Key Options |
|---|---|---|
| `flashtoml init DIR` | Scaffold starter `firmware.toml` | `--json` |
| `flashtoml build MANIFEST` | Compile partitions + `partitions.h` | `--dry-run`, `--json` |
| `flashtoml inspect IMAGE` | Inspect ELF, UF2, HEX, DFU, LittleFS, FAT, FCFG, or TOML | `--block-size N`, `--json` |
| `flashtoml verify IMAGE...` | Verify 1+ targets (exit `1` on any error) | `--block-size N`, `--json` |
| `flashtoml extract IMAGE -o DIR` | Extract LittleFS/FAT files or DFU/UF2/HEX/ELF payloads | `--block-size N`, `--json` |
| `flashtoml convert IN -o OUT` | Convert between `.elf`, `.bin`, `.hex`, `.uf2`, `.dfu` | `--format`, `--base-addr`, `--family`, `--vid`, `--pid`, `--json` |
| `flashtoml families` | List built-in Microsoft UF2 family IDs | `--json` |
| `flashtoml gui` | Launch Windows-10-style Tkinter desktop GUI | — |

<details>
<summary>📋 Sample Build &amp; Verify Output</summary>

```text
✓ Built: 2 partition(s), 69,632/2,097,152 B (3.3%), SHA-256: acce2275bce5177c…
  0x10000000..0x10001000  config           [kv] payload=46 B / slot=4,096 B
  0x10001000..0x10011000  lfs_data         [littlefs] payload=65,536 B / slot=65,536 B
  → bin      myboard\output\myboard.bin
  → uf2      myboard\output\myboard.uf2
  → hex      myboard\output\myboard.hex
  → dfu      myboard\output\myboard.dfu
  → c_header myboard\output\partitions.h
UF2: 257 block(s), 65,582 payload B, family=0xE48BFF56 (rp2040)
  0x10000000..0x1000002E (46 B)
  0x10001000..0x10011000 (65,536 B)
✓ valid UF2 (myboard\output\myboard.uf2)
✓ valid IHEX (myboard\output\myboard.hex)
✓ valid DFU (myboard\output\myboard.dfu)
```

</details>

---

## 🖥️ Desktop GUI

Launch the pure-stdlib Tkinter desktop tool with `flashtoml gui` or `flashtoml-gui`:

- **Build (`firmware.toml`)**: Pick or initialize a `firmware.toml`, run a `--dry-run` partition plan, or build all outputs with memory usage & SHA-256 summary.
- **Inspect & Verify**: Auto-detect and inspect/verify any `.uf2`, `.hex`, `.dfu`, `.elf`, LittleFS, FAT12/16, `FCFG`, or `firmware.toml` file, or extract contents to a folder.
- **Convert Image**: Convert between `.elf`, `.bin`, `.hex`, `.uf2`, and `.dfu` with UF2 family presets and DFU VID/PID fields.

---

## 📝 `firmware.toml` Reference

```toml
name = "SensorNode"

[flash]
base       = "0x08000000"   # Flash base address
size       = "1MiB"         # Total flash size (B / K / KB / KiB / M / MB / MiB / 0x...)
erase_size = 4096           # Erase sector alignment check
fill       = 0xFF           # Unprogrammed flash fill byte
pad_full   = false          # Set true to pad merged .bin to full flash.size

[uf2]
family       = "stm32f4"    # Built-in name or 0x... hex family ID
payload_size = 256          # Data bytes per 512B UF2 block (1..476)

[dfu]
vid        = 0x0483
pid        = 0xDF11
bcd_device = 0xFFFF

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
    flashtoml verify output/sensornode.uf2 output/sensornode.hex output/sensornode.dfu --json
```

---

## 🛠️ Troubleshooting & FAQ

<details>
<summary><strong>Can I include inline config strings or files without creating folders on disk?</strong></summary>

Yes — both `littlefs` and `fat` partition types support `[partitions.files]` inline maps (strings or `[byte, ...]` arrays), and `kv` supports `[partitions.entries]` integers/strings packed into a CRC-32-protected `FCFG` binary blob.

</details>

<details>
<summary><strong>Limitations</strong></summary>

- Vendor-specific ROM secure-boot signatures (e.g., RSA/ECDSA trailers beyond generic `patch_size_offset` / `patch_crc32_offset`) are outside scope unless passed via pre-signed `.bin` partition inputs.
- LittleFS v2 and FAT12/16 images are verified offline by FlashTOML's byte-level parsers (`read_littlefs_image()`, `read_fat_partition()`); always test-flash on your target MCU bootloader during hardware bring-up.
- DFU `.dfu` support covers the standard USB DFU 1.1 16-byte `UFD` suffix (not ST's proprietary `DfuSe` prefix multi-target wrapper).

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
