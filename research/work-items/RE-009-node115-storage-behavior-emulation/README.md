# RE-009 Node #115 Storage (`db/*` + RocksDB FFI) Behavior Emulation & Differential Closure

This packet runs pinned Linux x86-64 node #115 machine code inside the shared
offline x86-64 interpreter `tools/x86_115.py` (never executing the captured
binary) and differentially checks `src/node115-db` (and its linked storage
micro-crates) against **137** live emulated vectors across **16** `#115`
storage and RocksDB wrapper functions (plus **3** native in-binary callees):

- **Target binary:** `artifacts/node/115/hl-node` (105,896,032 B)
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `storage` (Issue #3910)

## Emulated Node #115 Entry Points (`vectors.tsv`, 137 vectors across 16 functions)

1. **`IndexedArtifactContentSerde::visit_str` (`0x1500470`, `db/src/block_reader.rs`, 12 vectors):**
   All 5 valid variant names (`NodeMetadata`=0, `VisorMetadata`=1, `HotfixMetadata`=2,
   `NodeArtifact`=3, `PublisherBinaryMetadata`=4) + 7 invalid/boundary strings verified
   against `node115_db::indexed_artifact_variant::IndexedArtifactVariant::from_name`.
2. **`<&DbWriteError as Debug>::fmt` (`0x3d525a0`, `db/src/rocks_db.rs`, 4 vectors):**
   `InvalidMarkerWrite` (tag 0) and `InvalidDataWrite` (tag 1) in compact and `{:#?}` modes.
3. **`OwnedDbDir::new` `"checkpoint"` path guard (`0x16961b0` + native `0x1696870`, `db/src/owned_db_home.rs`, 16 vectors):**
   Exercises all 4 `#115` substring-search length tiers (`<10`, `==10`, `11..=24` scalar,
   `25..=73` SSE2 `pcmpeqb`, `>=74` Two-Way), verifying clean pass vs panic at
   `db/src/owned_db_home.rs:21:9` against `node115_db::owned_db_home::validate_owned_db_path`.
4. **`db_home` shard-bundle guards (`0x44699c0` + native `0x43cd5b0` EVM; `0x5a007c0` + native `0x59dbff0` Core L1, `db/src/db_home.rs`, 10 vectors):**
   Confirms live `#115` semantics: `0x44699c0` rejects paths containing `"EvmState"` and
   `0x5a007c0` rejects paths containing `"Exchange"` or `"Rpc"` at `db/src/db_home.rs:85:13`.
5. **`db_hub` live (`0x3d4c7c0`) & slow (`0x57c58d0`) shard routers (`db/src/db_hub.rs`, 58 vectors):**
   All **29 `DbKind` tags (`0..=28`) × 2 tiers**, verifying exact 3-shard bitmask routing
   (`0`/`1`/`2`), exact 2-byte prefixes from both `.data.rel.ro` pointer tables (`0x6479df0`
   and `0x64b1038`), core-tier predicate (`<= 0x14`), and `dhs/` hourly-writer routing (`21`/`22`/`23`)
   against `node115_db::db_hub::DbKind`.
6. **RocksDB open option profiles (`0x4524660` EvmState live & `0x57c6530` Core L1, `db/src/owned_db_home.rs` + `db/src/rocks_db.rs`, 10 vectors):**
   Live `#115` machine code driving mock `librocksdb-sys` C-API hooks, verifying
   `create_if_missing=1`, `write_buffer_size=128 MiB`, `block_size=16 KiB` (EVM) vs `32 KiB`
   (Core L1), `cache_create_lru=2 GiB` vs `16 GiB`, caller GiB overrides, `u64::MAX`
   saturation at `1<<54`, and live `db/src/db_home.rs:85:13` guard propagation against
   `node115_db::owned_db_home::OwnedDbOpenConfig::for_profile`.
7. **RocksDB table read, write, checkpoint & property FFI wrappers (`0x3d5e960`, `0x3d5eba0`, `0x2a0e680`, `0x1697060`, `0x1696e00`, `0x16971b0`, 18 vectors):**
   Live `#115` execution into mock `librocksdb-sys` C-API hooks covering `rocksdb_get_pinned`
   (found/not-found/null-readopts/C-API errstr), `rocksdb_write` (ok niche `0x8000_0000_0000_0000`,
   null-writeopts panic at `z_vendor/rocksdb/src/db_options.rs:3195:9`, C-API errstr + destroy),
   `Checkpoint::new` (ok/null-object/C-API errstr), `Checkpoint::create_checkpoint` (ok/C-API errstr/NUL-byte),
   and `DBCommon::property_value` (found/not-found).
8. **Dec 11 named path helpers (`0x16928b0`, `0x16929b0`, `0x1692ab0`, 9 vectors):**
   Live `#115` execution verifying `evm_db_hub_fast`, `evm_db_hub_slow`, and
   `CheckpointHome::path` across `0`, `1`, `42`, `987654321`, and `u64::MAX`.

## Corruption Controls & Offline Crate Closure

- **6/6 live binary corruption controls** in `emulate.py --self-test` patch real `#115`
  instruction bytes in-memory (`0x15004d4`, `0x1696232`, `0x3d4c7e6`, `0x45247f4`,
  `0x57c66c8`, `0x1697149`) and prove every mutation alters the emulated vectors.
- All **8/8** `storage` `implementation_paths` crates pass clean empty-`CARGO_HOME`
  `cargo +1.95.0 test --offline --locked` with **0** `crates.io` registry entries
  (verified by `tests/test_storage_behavior_emulation_115.py`).

## Reproduce & Verify

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-009-node115-storage-behavior-emulation/emulate.py --self-test
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_storage_behavior_emulation_115 -v
(cd research/work-items/RE-009-node115-storage-behavior-emulation && sha256sum -c MANIFEST.sha256)
```
