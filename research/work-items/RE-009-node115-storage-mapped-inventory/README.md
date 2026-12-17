# RE-009 Node #115 Unified `storage` Mapped Inventory

- **Target binary:** `artifacts/node/115/hl-node` (105,896,032 B)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `storage` (Issue #3910)
- **Claim status:** Observation for all `.eh_frame` FDE extents, `.data.rel.ro` `Location` structs, `.rodata` literals/tables, `.text` instruction anchors, `librocksdb-sys` C-API FFI GOT/entrypoint bindings, and static `E8` call edges. Supports the `storage` `mapped` gate only (`total_function_windows_for_identity` stays `null` pending uncompared outbound callee attribution; `identity` remains `false`).

## Purpose (Closes Verifier Audit #356 & Dec 11 `mapped` Objections)

The December 11 review rated `storage` `mapped` only `partially_supported` because `RE-009-node115-storage-db-closure`:
1. Reached only the 21 FDEs carrying a `db/src/*.rs` panic `Location` (`32,810 B`), omitting serde visitors (`IndexedArtifact`, `EvmDbSerde`), `Display`/`Debug` impls (`DbWriteError`), checkpoint/shard/snapshot helpers (`0x16928b0`, `0x16929b0`, `0x1692ab0`, `0x1698c00`), monomorphized generics, and drop glue.
2. Left the RocksDB C/C++ FFI and column-family call surface open.
3. Depended on the git-ignored generated file `work/index/node-115-fde.tsv`, causing a clean-checkout failure in `tests/test_storage_db_closure_115.py`.

This packet resolves all three objections directly from `artifacts/node/115/hl-node` (zero dependency on `work/index/*.tsv`).

## Unified Binary-Verified Inventory

| Metric | Count / Value |
| --- | ---: |
| Observed `db/src/*.rs` files & `.data.rel.ro` `Location`s (`.rela.dyn`) | 5 / 5 files, 28 / 28 `Location`s |
| Legacy `db/src` closure FDEs (`RE-009-node115-storage-db-closure`) | 21 (`32,810 B`) |
| Registered first-party `storage` byte-windows (0 extent mismatches) | 113 (`50,599 B`) |
| Non-sibling `src/node115-*` storage crate cited `#115` FDEs | 77 |
| Strictly `storage`-bracketed residual `.eh_frame` FDEs | 17 (`16,019 B`) |
| **Unified distinct first-party `storage` `#115` `.eh_frame` FDEs** | **176 (`127,957 B`)** |
| First-party FDEs outside the 21-FDE `db/src` closure | 155 (incl. all 4 Dec 11 named helpers) |
| Legacy `RE-009-i3910-storage-residual-fdes` reconciliation | 31 / 31 accounted (26 registered, 5 in closure) |
| Verified `.rodata` literals / `.text` anchors / `.data.rel.ro` tables | 19 / 11 / 1 (`0x6479df0 -> 0x7bd4ed`) |
| Separate `storage` dependency windows (`rust-core` 208, `rust-alloc` 60, `vendored-crates` 44) | 312 (`90,404 B`, 0 mismatches) |
| Verified `z_vendor/rocksdb/src/*.rs` `.data.rel.ro` `Location`s | 8 / 8 (`db.rs`, `db_iterator.rs`, `db_options.rs`) |
| Verified `librocksdb-sys 0.11.0+8.1.1` `rocksdb_*` C-API FFI GOT targets called | 41 (of 66 registered C-API / 10,221 `librocksdb-sys`) |
| External sibling callers explicitly excluded (`external_callers.tsv`) | 7 (`53,158 B`, zero overlap) |
| Internal static `E8` edges / distinct uncompared outbound `E8` callees | 58 / 76 |
| `total_function_windows_for_identity` | `null` |

## RocksDB C-API FFI & Column-Family Call Surface (`rocksdb_ffi_surface.tsv`)

All 41 `librocksdb-sys 0.11.0+8.1.1` `rocksdb_*` C-API functions invoked via GOT (`FF 15`/`FF 25`) from storage and RocksDB wrapper FDEs are verified directly against `.rela.dyn` and `.eh_frame`, covering database open/close (`rocksdb_open`, `rocksdb_open_column_families`, `rocksdb_close`), options/LRU block cache (`rocksdb_options_*`, `rocksdb_block_based_options_*`, `rocksdb_cache_create_lru`/`destroy`), point reads (`rocksdb_get_pinned`, `rocksdb_pinnableslice_*`, `rocksdb_readoptions_*`), writes/batches (`rocksdb_write`, `rocksdb_writebatch_*`, `rocksdb_writeoptions_*`), iterators (`rocksdb_create_iterator`, `rocksdb_iter_*`), checkpoints (`rocksdb_checkpoint_*`), properties (`rocksdb_property_value`), and env teardown (`rocksdb_env_destroy`).

## Outbound Call Graph & Zero-Inflation Partition

- Static `E8` calls leaving the 176-FDE unified first-party set reach registered sibling first-party windows (`abci: 9`, `evm: 2`, `foundation: 17`), registered dependency windows (`foundation:rust-core: 66`, `foundation:vendored-crates: 67`, `foundation:rust-alloc: 48`, `foundation:rust-std: 15`, `storage:rust-core: 53`, `storage:rust-alloc: 23`, `storage:vendored-crates: 15`, `action-wire:rust-core: 1`, `transport:vendored-crates: 1`), and 76 distinct uncompared outbound callees.
- Sibling callers (`0x38c40f0` carrying `l1/src/abci/engine.rs` plus 6 ABCI/exchange/transport callers from `RE-009-node115-rocksdb-profiles-and-apply-block-lifecycle`) are excluded from `inventory.tsv` and recorded in `external_callers.tsv`.

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-node115-storage-mapped-inventory/verify.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_storage_mapped_inventory_115 -v
(cd research/work-items/RE-009-node115-storage-mapped-inventory && sha256sum -c MANIFEST.sha256)
```
