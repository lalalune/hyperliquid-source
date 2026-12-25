# RE-009 node #115: `storage` data closure wave 4 — final 37 items (`1,167 B`, `241/241 = 100%`)

- **Component:** `storage` (issue #3910).
- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed as data, never executed).
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)`, `-Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0`. Zero Cargo, zero `registry+` crates.io dependencies, `#![forbid(unsafe_code)]`.
- **Claim:** registers the final **37** previously uncovered `.rodata` (`27` items, `503 B`) and `.data.rel.ro` (`10` items, `664 B`) data windows (`1,167 B` total) referenced by registered first-party `storage` functions in `research/data-windows/agy-storage-data-wave4.json`, bringing `storage` `.rodata`/`.data.rel.ro` reference coverage to **`241 / 241 (100.00%)`** with zero overlaps across all existing data windows. No code window or gate changes.

## Breakdown

- **27 first-party `storage` items** (`"dependency"` omitted): format templates (`0x44d94f`, `0x44f3c9`, `0x7cb39e`), `KECCAK_EMPTY` constants (`0x452020`, `0x4537f0`, `0x4585a0`), serde / table / command literals (`0x451b80`, `0x453b10`, `0x454600`, `0x455760`, `0x459188`, `0x4659e5`, `0x5ca762`, `0x7a03fb`, `0x7a145c`, `0x7a1462`, `0x93e2a0`, `0x93ed59`), 7-entry jump table in `0x26985d0` (`0x5f2b14`), 2 `RocksDbShard` `#[derive(Debug)]` relative-offset tables (`0x7d36d0`, `0x93c678`), 3 `.data.rel.ro` `&str` fat pointers (`0x641ef90`, `0x642b4a8`, `0x6445158`), `RocksDbShard` name pointer table (`0x6408c50`), and 2 `DbKind` 29-entry prefix pointer tables (`0x6479df0`, `0x64b1038`).
- **3 `rust-core` items**: `"called \`Result::unwrap()\` on an \`Err\` value"` (`0x47b363`, `0x7a1618`, `0x7d3ca8`).
- **2 `rust-alloc` items**: `"no entry found for key"` (`0x7a0590`, `0x918714`).
- **5 `vendored-crates` items**: `InvalidDataWrite` (`0x451bf0`), `revm-bytecode` panic `Location` (`0x646ec98`), `anyhow::Error` `Debug` vtable (`0x646eaf8`), `rocksdb::Error` `Debug` vtable (`0x648f300`), and `bytes::Bytes` 5-slot `Vtable` (`0x648c7d0`).

All **74** `.rela.dyn` `R_X86_64_RELATIVE` pointer slots across the 10 `.data.rel.ro` items are independently verified against `#115` `.rodata` string payloads or `.eh_frame_hdr` FDE entry points.

## Reproduce

```sh
CARGO_HOME=/tmp/empty-cargo-home python3 -B research/work-items/RE-009-node115-agy-storage-data-wave4/verify.py --rebuild --check
(cd research/work-items/RE-009-node115-agy-storage-data-wave4 && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_agy_storage_data_wave4_115 -v
```

## Registry split (`research/data-windows/agy-storage-data-wave4.json`)

- **31 items (`630 B`)** are registered in `research/data-windows/agy-storage-data-wave4.json`: 25 of the 27 `.rodata` items (`494 B`, `relocations: null`) plus the 6 `.data.rel.ro` items with comparable non-relocation bytes (`0x641ef90`, `0x642b4a8`, `0x6445158`, `0x646eaf8`, `0x646ec98`, `0x648f300`; `136 B` total, each citing its exact `records.json` `R_X86_64_RELATIVE` relocation list).
- **2 shared `.rodata` items (`9 B`)**, the extension `rmp` (`0x4659e5`) and the template `{:#x}` (`0x7cb39e`), are registered with owner `foundation` by [RE-009-i3910-small-data-items](../RE-009-i3910-small-data-items/README.md). `0x4659e5` was recorded here as the two-byte command `rm` before; `0x422f41f` passes length 3.
- **4 all-pointer `.data.rel.ro` tables (`528 B`, 66 `.rela.dyn` pointers)** (`0x6408c50` 24 B, `0x6479df0` 232 B, `0x648c7d0` 40 B, `0x64b1038` 232 B) have 0 non-relocation bytes, so per `tools/byte_progress.py` (`len(masks) < len(target)`) they are verified in `records.json` and `verify.py` for closure evidence without shard entries.
