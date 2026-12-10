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

The test suite runs completely offline using synthetic ELF32 binaries, multi-block LittleFS v2 partitions, FAT12 volumes, UF2/HEX/DFU images, and overlap/alignment validation cases.

---

## CLI Smoke Check

```powershell
flashtoml init board_demo
flashtoml build board_demo\firmware.toml
flashtoml verify board_demo\output\myboard.uf2
flashtoml inspect board_demo\output\myboard.hex
flashtoml families
```

---

## Codebase Map

| Module | Responsibility |
|---|---|
| `flashtoml/elf.py` | Pure-Python ELF32 / ELF64 `PT_LOAD` segment extractor at `p_paddr` |
| `flashtoml/formats.py` | UF2 encoder/decoder + Microsoft family table, Intel HEX, USB DFU 1.1 suffix & KV blobs |
| `flashtoml/littlefs.py` | LittleFS v2 metadata block pair (`mdir`), `lfs_crc`, inline & CTZ skip-list writer + verifier |
| `flashtoml/fat12.py` | Minimal FAT12/FAT16 flash volume builder for host files or inline TOML content |
| `flashtoml/builder.py` | Declarative `firmware.toml` parser, overlap/alignment guards, header CRC-32 patching & C header emitter |
| `flashtoml/__main__.py` | `flashtoml` CLI (`init`, `build`, `inspect`, `verify`, `families`) |

---

## Guidelines

- **Pure stdlib runtime:** Only Python stdlib modules (`tomli` on `<3.11`). No dependency on external `objcopy` or `mklittlefs` binaries.
- **Exact binary specs:** Document any format flags or constants and add round-trip tests in `tests/test_flashtoml.py`.
- **Line endings:** Keep `.py`, `.toml`, `.yml`, `.md` files with LF (`\n`) per `.gitattributes`.
