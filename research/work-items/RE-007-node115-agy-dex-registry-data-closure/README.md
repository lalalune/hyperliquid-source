# RE-007 node #115: Pillar 4 data & vtable closure for `dex-registry`

- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- **Component:** `dex-registry`.
- **Toolchain:** offline `rustc 1.95.0 (59807616e 2026-04-14)` (`--target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0 --crate-type=lib --emit=obj`). Zero Cargo, zero crates.io dependencies, `#![forbid(unsafe_code)]`, zero byte transplantation.
- **Scope:** closes all **89** previously uncovered data references across the 622 first-party `dex-registry` functions (621 registered + open `0x4469de0`) plus **4** newly-discovered pointer/offset-reached `.rodata` strings (`0x44e909`, `0x7d230a`, `0x7d233f`, `0x7d2358`), with **0 overlaps** against all existing and pending data-window shards.

## Contents

### 1. Shard-registered compiled objects (`research/data-windows/agy-dex-registry-closure-data.json`)
- **75 compiled objects (`1,876 B` raw-equal, `3` `.rela.dyn` `R_X86_64_RELATIVE` slots audited, `0` overlaps)** covering **83 / 89** uncovered direct refs + **4 / 4** pointer/offset-reached `.rodata` strings:
  - **3** `.rodata` `format_args!` template strings (`106 B`: `0x434aac`, `0x436b93`, `0x43e2f6`)
  - **1** `.rodata` pointer-reached `core::panic::Location` filename (`36 B`: `0x44e909`, `"l1/src/dex_registry/dex_registry.rs\0"`, reached via `0x648b978`)
  - **6** `.rodata` numeric / SIMD constants (`136 B`, covering 8 direct refs: `0x451c00`, `0x455190`, `0x4575a0`, `0x4577c0`+`0x4577d0`, `0x458640`+`0x458650`, `0x459530`)
  - **11** `.rodata` LLVM relative switch jump tables (`356 B`: `0x5d1894`, `0x60922c`, `0x60923c`, `0x60a4f4`, `0x60a504`, `0x7bf7a4`, `0x7bfe84`, `0x7c02c8`, `0x7c0708`, `0x92658c`, `0x92659c`; every 4-byte `fn_va + bo - jt_va` entry and compiled switch arm-equivalence class verified)
  - **1** `.rodata` `usize[3]` string length lookup table (`24 B`: `0x7d35d0` in `0x446a860`) and **1** `.rodata` 3-entry LLVM relative-offset string lookup table (`12 B`: `0x7d35e8` -> `0x7d230a`, `0x7d233f`, `0x7d2358` in `0x446a860`)
  - **49** `.rodata` error/serde/Expecting string literals (`1,126 B`, covering 55 direct refs + the 3 offset-reached strings `0x7d230a`, `0x7d233f`, `0x7d2358`)
  - **3** `.data.rel.ro` objects with comparable non-relocation bytes (`80 B`, `3` `.rela.dyn` `R_X86_64_RELATIVE` slots audited):
    - `0x646f048` (`32 B`, covers `0x646f048` + `0x646f058`): empty `hashbrown::raw::RawTable` (`+0 -> 0x450150` `EMPTY_GROUP`, already covered in `.rodata`)
    - `0x648b978` (`24 B`): `core::panic::Location` `l1/src/dex_registry/dex_registry.rs:37:48` (`+0 -> 0x44e909`, covered above)
    - `0x648bdb8` (`24 B`): `core::panic::Location` `/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core/entry.rs:195:26` (`+0 -> 0x44b746`, already covered in `.rodata`)

### 2. Pointer-only `.data.rel.ro` `LocalKey` objects (`records.json["pointer_only_records"]`)
- **5 compiled 8-byte `std::thread::local::LocalKey<Cell<(u64, u64)>>` objects (`40 B`, `5` `.rela.dyn` `R_X86_64_RELATIVE` slots)** covering **5 / 89** uncovered refs (`0x641ce88 -> 0x1879450`, `0x6420040 -> 0x1d92440`, `0x64624c8 -> 0x3000c80`, `0x647b330 -> 0x3f1a8a0`, `0x64978f0 -> 0x484e0a0`).
- Every target `.text` address is an already-registered `RandomState` `FnOnce::call_once` FDE in `research/byte-windows.json` + shards (`0` unregistered).
- Because all 8 bytes are covered by an `R_X86_64_RELATIVE` relocation (`0` non-relocation bytes), `tools/byte_progress.py` (`len(masks) < len(target)`) refuses pointer-only windows in `research/data-windows/*.json`. Following `RE-009-node115-agy-storage-data-wave4`, they are compiled from `src.rs` and verified in `records.json` + `verify.py` without shard entries.

### 3. Cross-shard shared object excluded to avoid overlap
- **1 / 89** ref: `.data.rel.ro` `dyn core::fmt::Debug` vtable `0x6484140` (`32 B`, drop `0x42320d0`, size `112`, align `16`, fmt `0x46ef6d0`; both `.text` slots already registered) is excluded from `agy-dex-registry-closure-data.json` because `research/data-windows/agy-infoapi-closure-data.json` (`node115-agy-infoapi-data-6484140`) already registers it.

## Verification

```bash
(cd research/work-items/RE-007-node115-agy-dex-registry-data-closure && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-007-node115-agy-dex-registry-data-closure/verify.py --self-test
python3 -B research/work-items/RE-007-node115-agy-dex-registry-data-closure/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_agy_dex_registry_data_closure_115.py -v
```
