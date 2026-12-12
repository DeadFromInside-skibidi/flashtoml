# Changelog

## 0.2.0

### Fixed
- **FAT12/16 multi-cluster subdirectory allocation & bounds (`flashtoml.fat12`)**: Pre-computed directory VFAT/LFN slot sizes before allocating clusters so large subdirectories never overwrite adjacent data; added root directory capacity checks, path traversal (`..`/`.`) guards, case-insensitive collision rejection, and FAT12/16 cluster-count boundary tuning around 4084 clusters.
- **LittleFS auto-detected `block_size` & safety (`flashtoml.littlefs`)**: `read_littlefs_image()` now auto-detects `block_size` from the superblock when `block_size=None` (fixing inspection/verification of 256/512/1024/2048/8192 B flash images), separates soft tails (`0x600`) from global hard tails (`0x601`), verifies `len(img) == block_size * block_count`, guards directory cycles, and rejects `..` or file-vs-directory name collisions.
- **Intel HEX, UF2 & KV validation (`flashtoml.formats`)**: Added strict payload-length checks (`01`–`05`), line-numbered hex parse errors, overlapping-record rejection, `0x03` start segment address decoding, UF2 multi-family mismatch detection, and KV blob key/value/uint32 bounds checks.
- **ELF bounds & overlap guards (`flashtoml.elf`)**: Validated `e_phentsize` and program header table EOF bounds; rejected overlapping `PT_LOAD` segments in `to_flat_binary()`.
- **Manifest compiler & patch safety (`flashtoml.builder`)**: Replaced `lstrip`/`rstrip` size parsing with a strict regex, bounds-checked `patch_size_offset` / `patch_crc32_offset` / `patch_crc32_start`, rejected unknown `output.formats`, duplicate partition names, C macro symbol collisions, and simultaneous `addr` + `offset`.

### Added
- **FAT12/16 read-back verifier (`flashtoml.fat12`)**: Added `FatInfo`, `read_fat_partition()`, and `verify_fat_partition()` checking BPB geometry, FAT1/FAT2 parity, VFAT LFN checksums, `.`/`..` links, and cluster chains.
- **DFU & FCFG decoders (`flashtoml.formats`)**: Added `parse_dfu_suffix()`, `strip_dfu_suffix()`, and `unpack_kv_blob()`.
- **Unified inspector, extractor & converter (`flashtoml.inspector`)**: Magic-first detection across ELF, UF2, Intel HEX, USB DFU 1.1, LittleFS, FAT12/16, FCFG, and `firmware.toml`; added `flashtoml extract` and `flashtoml convert`, multi-target `verify`, `build --dry-run`, `--json` everywhere, and `FLASH_ERASE_SIZE` / `PART_*_END` in `partitions.h`.
- **Desktop Tkinter GUI (`flashtoml.gui`)**: Added `flashtoml gui` / `flashtoml-gui` (Build, Inspect & Verify, Convert Image tabs) with main-thread Tk snapshotting and worker-thread execution.

## 0.1.0

Initial public open-source release.

### Added
- Pure-Python ELF32/ELF64 `PT_LOAD` physical address extractor (`flashtoml.elf`).
- UF2 encoder/decoder with 16 built-in Microsoft family IDs, Intel HEX codec, USB DFU 1.1 `UFD` CRC-32 suffix codec, and `FCFG` KV config serializer (`flashtoml.formats`).
- LittleFS v2 image builder & byte-level verifier (`flashtoml.littlefs`) supporting metadata pairs, `lfs_crc`, inline files, subdirectories, and CTZ skip-list multi-block files.
- FAT12/FAT16 flash partition builder (`flashtoml.fat12`).
- Declarative `firmware.toml` compiler (`flashtoml.builder`) with erase-size alignment checks, overlap guards, `patch_size_offset` / `patch_crc32_offset` header patching, and C `partitions.h` generation.
- CLI entrypoint `flashtoml` (`init`, `build`, `inspect`, `verify`, `families`) and offline unit tests (`tests/test_flashtoml.py`).
