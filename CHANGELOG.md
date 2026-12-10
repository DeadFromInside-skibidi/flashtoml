# Changelog

## 0.1.0

Initial public open-source release.

### Added
- Pure-Python ELF32/ELF64 `PT_LOAD` physical address extractor (`flashtoml.elf`).
- UF2 encoder/decoder with 16 built-in Microsoft family IDs, Intel HEX codec, USB DFU 1.1 `UFD` CRC-32 suffix codec, and `FCFG` KV config serializer (`flashtoml.formats`).
- LittleFS v2 image builder & byte-level verifier (`flashtoml.littlefs`) supporting metadata pairs, `lfs_crc`, inline files, subdirectories, and CTZ skip-list multi-block files.
- FAT12/FAT16 flash partition builder (`flashtoml.fat12`).
- Declarative `firmware.toml` compiler (`flashtoml.builder`) with erase-size alignment checks, overlap guards, `patch_size_offset` / `patch_crc32_offset` header patching, and C `partitions.h` generation.
- CLI entrypoint `flashtoml` (`init`, `build`, `inspect`, `verify`, `families`) and offline unit tests (`tests/test_flashtoml.py`).
