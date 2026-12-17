# RE-009-i3910-prefix-db-and-tar-complete

Clean-room offline Rust 1.95.0 reconstruction and relocation-qualified machine-code
verification of 6 previously unmatched first-party `storage` (`db`) `.eh_frame` `.text` FDEs
in Linux x86-64 `hl-node` #115.

## Target & Scope

- **Target binary**: `artifacts/node/115/hl-node` (105,896,032 bytes)
- **Target SHA-256**: `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component**: `storage` (GitHub issue `#3910`; `identity` gate remains `false`)
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, offline, zero external crates
- **Build profile**: edition 2021 (`jem_shim.rs` edition 2024), `-C opt-level=3`, `-C overflow-checks=yes`, `-C lto=thin` (`-C codegen-units=16` for `cgu16.rs`, `-C codegen-units=1` for `cgu1.rs`), minimal 40-line `jem_shim.rs` `GlobalAlloc` adapter matching `tikv-jemallocator` 0.6.0 `_rjem_je_malloc`/`_rjem_je_sdallocx` ABI; `#![forbid(unsafe_code)]` on all reconstructed storage code (`ext.rs`, `cgu16.rs`, `cgu1.rs`). Zero byte transplantation.

## Verified Node #115 FDE Windows (6 FDEs, 1,381 B)

| Window ID | `.eh_frame` VA Range | Bytes | Raw-Equal B | Relocs (B) | Non-Reloc Diffs | Reconstructed Function |
|---|---|---:|---:|---:|---:|---|
| `node115-i3910-storage-db-home-write-tar-complete-4468b70` | `0x04468b70..0x04468c17` | 167 | 128 | 10 (40) | 0 | `db_home::write_tar_complete` |
| `node115-i3910-storage-prefix-db-encode-key-b256-3d47ec0` | `0x03d47ec0..0x03d48019` | 345 | 288 | 15 (60) | 0 | `PrefixDb::encode_key_b256` (CGU 1) |
| `node115-i3910-storage-prefix-db-encode-key-b256-57c4710` | `0x057c4710..0x057c4869` | 345 | 300 | 15 (60) | 0 | `PrefixDb::encode_key_b256` (CGU 2) |
| `node115-i3910-storage-prefix-db-full-key-b256-3d48680` | `0x03d48680..0x03d486f9` | 121 | 104 | 5 (20) | 0 | `PrefixDb::full_key_b256` (CGU 1) |
| `node115-i3910-storage-prefix-db-full-key-b256-57c4870` | `0x057c4870..0x057c48e9` | 121 | 105 | 5 (20) | 0 | `PrefixDb::full_key_b256` (CGU 2) |
| `node115-i3910-storage-typed-db-delete-key-slot-3d4c6a0` | `0x03d4c6a0..0x03d4c7ba` | 282 | 226 | 15 (60) | 0 | `TypedDb::delete_key_slot` |
| **Total** | — | **1,381** | **1,151** | **65 (260)** | **0** | **6 / 6 relocation-qualified** |

## Established Semantics

1. **`db_home::write_tar_complete` (`0x04468b70`, 167 B)**: formats `"{dir}/TAR_COMPLETE"` via `OwnedDbDir`'s `Display` impl, invokes `fu_touch(&path)` with caller `Location` (`#[track_caller]`), and discards the `Result<(), AnyhowErr>` (dropping any error via vtable slot 0 before freeing the formatted `String`).
2. **`PrefixDb::encode_key_b256` (`0x03d47ec0` & `0x057c4710`, 2 × 345 B)**: encodes a 32-byte key (`B256`) by concatenating `[self.prefix.as_bytes().to_vec(), key.to_vec()]` via `concat_vecs(&[Vec<u8>])` and releasing both temporary buffers (proving `PrefixDb.prefix` is stored as `String` so `as_bytes().to_vec()` emits the `isize::MAX` capacity check before allocating).
3. **`PrefixDb::full_key_b256` (`0x03d48680` & `0x057c4870`, 2 × 121 B)**: appends an empty suffix vector via `concat_vecs(&[self.encode_key_b256(key), Vec::new()])`.
4. **`TypedDb::delete_key_slot` (`0x03d4c6a0`, 282 B)**: creates a `RocksDB` `WriteBatch` (`wb_create`), builds the prefixed key via inlined `batch_delete_slot(&mut wb, key)` (allowing `MemCpyOpt` call-slot folding directly into `[Vec<u8>; 2][0]` before inlining into the `WriteBatch` unwind scope), calls `wb_delete`, checks `wb_count(wb) != 0`, and consumes `wb` via `rocksdb_write_batch` (dropping `Result<(), RocksError>` via `test rsi, rsi; jle` into `_rjem_je_sdallocx`) or destroys an empty batch via `wb_destroy`.

## Verification & Controls

- Deterministic double offline rebuild (`rebuild.py --double-build`) confirms byte-identical `bodies.bin` and `records.json`.
- Negative/corruption controls (`rebuild.py --self-test`): 6/6 unmasked 1-bit flips rejected, 6/6 relocation +1-byte shifts rejected, 6/6 invalid relocation kinds rejected, 6/6 truncated bodies rejected.
- Full staged `tools/byte_progress.py::load_coverage` passes with 0 overlaps against `research/byte-windows.json`.
- Unit test suite: `PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_storage_i3910_prefix_db_and_tar_complete_115.py`.
- Remaining gaps: all 65 relocations remain masked (pending independent non-circular placement); remaining unmatched `storage` FDEs (`TypedDb::new`, `DbHub::new`, `owned_db_home`, `block_reader`, `db_home` checkpoint loaders) remain open for subsequent batches.
