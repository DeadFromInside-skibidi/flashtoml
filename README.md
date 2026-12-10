<div align="center">

# ⚡ FlashTOML

### Declarative Embedded Firmware Partition, ELF, UF2, Intel HEX, DFU & LittleFS v2 Compiler

*One `firmware.toml` → merged `.bin`, `.uf2`, `.hex`, `.dfu`, LittleFS v2 / FAT12-16 partitions & `partitions.h` — pure Python, zero vendor SDKs*

[![CI](https://github.com/DeadFromInside-skibidi/flashtoml/actions/workflows/ci.yml/badge.svg)](https://github.com/DeadFromInside-skibidi/flashtoml/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://python.org)
[![Platform: Windows | Linux | macOS](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux%20%7C%20macOS-0078D6)](#)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Pure%20Stdlib-2ea44f)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[Why FlashTOML?](#-why-flashtoml) · [Pipeline](#-how-flashtoml-works) · [Quick Start](#-quick-start) · [CLI Reference](#-cli-reference) · [firmware.toml Spec](#-firmwaretoml-reference) · [CI Integration](#-github-actions-ci-recipe) · [FAQ](#-troubleshooting--faq)

</div>

---

## 💡 Why FlashTOML?

Embedded developers targeting **RP2040/RP2350**, **STM32**, **ESP32**, **nRF52**, or **SAMD** routinely glue together fragile Makefiles and shell scripts calling `arm-none-eabi-objcopy`, `mklittlefs`, `uf2conv.py`, `srec_cat`, and `dfu-suffix` just to stitch a bootloader, application `.elf`, web-UI filesystem, and factory serial/config struct into a single flashable image.

| Ad-Hoc Board Scripts | FlashTOML |
|---|---|
| Silent partition overlaps or mis-aligned erase boundaries | Pre-flight guards reject unaligned offsets, overflowed sizes, and overlapping partitions |
| Requires GNU `objcopy`, `mklittlefs`, FUSE, & separate converter tools | Single `pip install` pure-Python tool (`tomli` only on Python 3.10) |
| Manual C macros drifting out of sync with flash addresses | Auto-emits matching `partitions.h` (`PART_*_ADDR`, `_OFFSET`, `_SIZE`) on every build |
| Guessing if `.uf2`, `.hex`, `.dfu`, or LittleFS images are corrupt | Built-in `flashtoml verify` checks UF2 blocks, IHEX checksums, DFU CRCs, and LittleFS `lfs_crc` metadata pairs |

### 🎯 Who Is FlashTOML For?
- **Firmware & IoT engineers** producing deterministic unified factory images (`bootloader + app + filesystem + NVS config`).
- **CI runners** packaging multi-partition `.uf2`, `.hex`, `.dfu`, and `.bin` releases without installing heavy MCU SDKs.
- **Hardware manufacturing rigs** stamping per-unit factory keys (`[partitions.entries]`) and patching header CRCs automatically.

---

## 🏗️ How FlashTOML Works

```mermaid
flowchart LR
    T["firmware.toml"] --> V["Alignment & Overlap<br/>Validator"]
    ELF["app.elf (PT_LOAD)"] --> V
    LFS["data/ → LittleFS v2<br/>(mdir + lfs_crc + CTZ)"] --> V
    KV["[partitions.entries]<br/>FCFG + CRC32 KV"] --> V
    V --> P["In-Place Patcher<br/>patch_size_offset &amp;<br/>patch_crc32_offset"]
    P --> OUT[".bin · .uf2 · .hex · .dfu · partitions.h"]
    OUT -->|flashtoml verify| CHK["Structural &amp; CRC Check"]
```

### ✨ Key Capabilities

| Area | How FlashTOML Handles It |
|---|---|
| 📐 **Layout & Overlap Guards** | Checks erase-sector alignment (`erase_size`), partition size bounds, `flash.size`, and overlapping spans before emitting bytes. |
| 🧬 **ELF32 / ELF64 Extractor** | Pulls `PT_LOAD` flash segments at physical load address (`p_paddr`) and captures entry points directly — no `objcopy` needed. |
| 📂 **LittleFS v2 & FAT12/16** | Packs valid **LittleFS v2** metadata block pairs (`LFS_TYPE_INLINESTRUCT` small files & `LFS_TYPE_CTZSTRUCT` skip-list files) or **FAT12/16** USB MSC volumes directly from folders or inline TOML tables. |
| 🔌 **Multi-Format Emitters** | Generates merged `.bin`, Microsoft `.uf2` (16 built-in families or custom hex IDs), Intel `.hex` (`04` extended linear + `05` start address), USB DFU 1.1 `.dfu` (`UFD` trailer + CRC-32), and C `partitions.h`. |
| 🔐 **KV Blobs & Header Patching** | Synthesizes CRC-32-verified key/value config blobs (`kv`) and patches little-endian `uint32` size/CRC-32 fields into image headers. |

---

## ⚡ Quick Start

```powershell
pip install git+https://github.com/DeadFromInside-skibidi/flashtoml

flashtoml init myboard
flashtoml build myboard\firmware.toml
flashtoml inspect myboard\output\myboard.uf2
flashtoml verify myboard\output\myboard.uf2
```

*(If `flashtoml` isn't recognized on Windows `PATH`, run `python -m flashtoml` instead.)*

<details>
<summary>📋 Sample Build &amp; Verification Output</summary>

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

## 📖 CLI Reference

| Command | Purpose |
|---|---|
| `flashtoml init <dir>` | Scaffold a starter `<dir>/firmware.toml` with KV config & LittleFS examples |
| `flashtoml build <manifest.toml>` | Compile all `[[partitions]]`, run overlap/alignment/patch checks, and emit configured outputs + `partitions.h` |
| `flashtoml inspect <image>` | Inspect a `.uf2`, `.hex`, `.dfu`, or LittleFS v2 `.bin` image (segments, flash range, file table) |
| `flashtoml verify <image>` | Validate checksums, magic bytes, sequence counts, and CRCs (exits `1` on error) |
| `flashtoml families` | List all 16 built-in Microsoft UF2 family IDs (`rp2040`, `rp2350-*`, `stm32*`, `esp32*`, `nrf52`, `samd21`, `samd51`) |

---

## 📝 `firmware.toml` Reference

```toml
name = "SensorNode"

[flash]
base       = "0x08000000"   # Flash base address
size       = "1MiB"         # Total flash capacity (supports K/KiB/M/MiB/0x...)
erase_size = 4096           # Erase sector alignment requirement
fill       = 0xFF           # Unprogrammed flash fill byte
pad_full   = false          # Pad .bin to full flash.size when true

[uf2]
family       = "stm32f4"    # Built-in family name or 0x... hex ID
payload_size = 256          # Payload bytes per 512B UF2 block (1..476)

[dfu]
vid = 0x0483
pid = 0xDF11

[output]
dir      = "output"
formats  = ["bin", "uf2", "hex", "dfu"]
c_header = true             # Emit output/partitions.h

[[partitions]]
name               = "app"
type               = "elf"          # elf | bin | hex | littlefs | fat | kv | fill
source             = "build/firmware.elf"
offset             = "0x00000000"   # Relative offset (or use addr = "0x08000000")
size               = "256KiB"
patch_size_offset  = 0x1C           # Patch little-endian u32 payload length
patch_crc32_offset = 0x20           # Patch little-endian u32 CRC-32

[[partitions]]
name       = "fs"
type       = "littlefs"
offset     = "0x00040000"
size       = "128KiB"
block_size = 4096
source_dir = "data/"                # Or use [partitions.files] for inline entries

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
- name: Assemble unified firmware image
  run: |
    pip install git+https://github.com/DeadFromInside-skibidi/flashtoml
    flashtoml build firmware.toml
    flashtoml verify output/sensornode.uf2
```

---

## 🛠️ Troubleshooting & FAQ

<details>
<summary><strong>Does LittleFS v2 support hardware bring-up / sub-directories / large files?</strong></summary>

Yes — `flashtoml.littlefs` emits valid v2.1 metadata pairs (`mdir`), subdirectories (`LFS_TYPE_DIRSTRUCT`), inline small files (`LFS_TYPE_INLINESTRUCT`), and multi-block CTZ skip-lists (`LFS_TYPE_CTZSTRUCT`) verified with exact `lfs_crc` checksums. Test-flash onto your target MCU bootloader during board bring-up.

</details>

<details>
<summary><strong>Limitations</strong></summary>

- Vendor-specific ROM secure-boot signatures (RSA/ECDSA trailers beyond generic `patch_size_offset` / `patch_crc32_offset`) are outside scope unless passed via pre-signed `.bin` partition inputs.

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
