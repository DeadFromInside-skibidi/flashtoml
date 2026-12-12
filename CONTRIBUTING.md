# Contributing to FlashTOML

Thanks for helping improve **FlashTOML**! Every contribution should keep embedded partition layout checks, filesystem generators, and firmware image verification fast, deterministic, and vendor-SDK-free.

---

## Local Development Setup

```powershell
git clone https://github.com/DeadFromInside-skibidi/flashtoml
cd flashtoml
python -m venv .venv
.venv\Scripts\activate
pip install -e .
python -m unittest discover -s tests -v
```

The test suite runs completely offline using synthetic ELF32/ELF64 binaries, multi-block LittleFS v2 partitions, multi-cluster FAT12/FAT16 volumes, UF2/HEX/DFU/FCFG images, conversion/extraction flows, and overlap/alignment validation cases.

---

## CLI Smoke Check

```powershell
flashtoml init board_demo
flashtoml build board_demo\firmware.toml --dry-run
flashtoml build board_demo\firmware.toml
flashtoml verify board_demo\output\myboard.uf2 board_demo\output\myboard.hex board_demo\output\myboard.dfu
flashtoml inspect board_demo\output\myboard.dfu --json
flashtoml families
```

---

## Codebase Map

| Module | Responsibility |
|---|---|
| `flashtoml/elf.py` | Pure-Python ELF32 / ELF64 `PT_LOAD` segment extractor at `p_paddr` |
| `flashtoml/formats.py` | UF2 encoder/decoder + Microsoft family table, Intel HEX, USB DFU 1.1 suffix & `FCFG` KV blobs |
| `flashtoml/littlefs.py` | LittleFS v2 metadata block pair (`mdir`), `lfs_crc`, inline & CTZ skip-list writer + verifier |
| `flashtoml/fat12.py` | FAT12/FAT16 flash volume builder & read-back verifier with VFAT LFN support |
| `flashtoml/builder.py` | Declarative `firmware.toml` parser, dry-run planner, overlap/alignment guards, header CRC-32 patching & C header emitter |
| `flashtoml/inspector.py` | Auto-detecting inspector, verifier, extractor, and format converter |
| `flashtoml/gui.py` | Windows-10-style Tkinter desktop GUI (`flashtoml gui` / `flashtoml-gui`) |
| `flashtoml/__main__.py` | `flashtoml` CLI (`init`, `build`, `inspect`, `verify`, `extract`, `convert`, `families`, `gui`) |

---

## Guidelines

- **Pure stdlib runtime:** Only Python stdlib modules (`tomli` on `<3.11`). No dependency on external `objcopy` or `mklittlefs` binaries.
- **Verify every written format:** Writers for filesystems/containers should be paired with read-back verifiers (`read_littlefs_image`, `read_fat_partition`, `decode_uf2`, `decode_ihex`, `parse_dfu_suffix`, `unpack_kv_blob`).
- **Thread-safe GUI:** Read all Tk variables on the main thread before spawning worker threads, and return results via a `queue.Queue` drained by `root.after()`.
- **Line endings:** Keep `.py`, `.toml`, `.yml`, `.md` files with LF (`\n`) per `.gitattributes`.
