# RE-002: Node #115 `rustc 1.95.0` Sysroot Sort/BTree/Sync-Once Wave-2 Census

## Scope & Attribution

- **Target binary**: `artifacts/node/115/hl-node` (Linux x86-64 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Source provenance**: Unmodified `rustc 1.95.0 (59807616e 2026-04-14)` sysroot (`core`, `alloc`, `std`, `MIT OR Apache-2.0`, see `licenses.json`) compiled in a workspace `.rlib` + `bin` layout (`harness/`) with `x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`, `--offline --locked`.
- **Attribution**: Strictly dependency-tagged ONLY (`rust-core`, `rust-alloc`, `rust-std`), `component: "foundation"`, `source_kind: "sysroot-crate rebuild"`, **zero first-party reconstruction credit**, zero `research/progress.json` gate changes.
- **Window prefix**: `node115-btree-once-w12-` (strictly disjoint from Wave-11 `research/byte-windows.json` and Wave-12 `RE-002-node115-collections-monomorph-census`).

## Results

- **Matched FDEs**: **`160`** complete `.eh_frame` `.text` FDEs (`0` overlaps internally, vs live Wave-11 `research/byte-windows.json` `49,879` windows, vs `RE-002-node115-collections-monomorph-census` `3,536` windows, and vs all committed sibling packets).
- **Matched `.text` bytes**: **`156,010 B`** (`+0.18635%` of node #115's `83,719,936 B` `.text`).
- **Raw-equal bytes**: **`150,981 / 156,010 B` (`96.78%`)**, `0` non-relocation mismatches, `0` relaxations via `tools/byte_progress.compare`.
- **Deduplicated `bodies.bin`**: `42,973 B` (`42.0 KB`) across `45` unique compiled sysroot templates.
- **Dependency breakdown**:
  - `rust-core`: **`116,504 B`** (`sort`: `79w`)
  - `rust-alloc`: **`36,455 B`** (`btree`: `35w / 34,901 B`, `vec`: `6w / 1,554 B`)
  - `rust-std`: **`3,051 B`** (`sync_once`: `40w / 3,051 B`)

## Airtight ELF Verification Gates

1. **Symbol gate**: Unmodified sysroot `core::slice::sort`, `alloc::collections::btree`, `alloc::vec`, `std::sync::{once,once_lock,lazy_lock}`, `std::thread::local`; zero harness tokens, zero `drop_in_place` glue.
2. **Extent & mask gate**: Complete `.eh_frame` `.text` FDE, `len >= 64 B`, `unmasked >= 48 B`, `masked * 2 <= len`, `100%` `byte_progress.compare` (`0` relaxations).
3. **`.data.rel.ro` `Location` provenance gate**: Every PC32 relocation resolving to a `.data.rel.ro` `core::panic::Location` struct points strictly to `library/{core,alloc,std}/src/*` (`0` first-party leakage; `75` FDEs / `67,398 B` direct `Location`-proven).
4. **Global disjointness**: `0` overlaps internally, vs live `research/byte-windows.json`, and vs all committed sibling packets.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-btree-once-wave2-census/census.py --verify
(cd research/work-items/RE-002-node115-btree-once-wave2-census && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_btree_once_wave2_census_115 -v
```
