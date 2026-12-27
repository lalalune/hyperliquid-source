# RE-004 node #115: Pillar 4 data & vtable closure for `assets`

- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- **Component:** `assets`.
- **Toolchain:** offline `rustc 1.95.0 (59807616e 2026-04-14)` (`--target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0 --crate-type=lib --emit=obj`). Zero Cargo, zero crates.io dependencies, `#![forbid(unsafe_code)]`, zero byte transplantation.
- **Scope:** closes all **37** net uncovered direct data references across the 1,032 first-party `assets` windows (`30` `.rodata`, `7` `.data.rel.ro`; excluding `0x7c87ef`/`0x7c87ff` covered by `agy-action-dispatch-closure-data.json` and `0x7bbfcf` covered upstream by `node115-assets-data-7bbfcf`) plus **1** uncovered pointer-reached `.rodata` filename (`0x434c18`, reached from registered `0x648b990`/`0x648b9a8`), with **0 overlaps** against all wired and staged data-window shards and **0 unregistered** `.text` or `.rodata` relocation targets.

## Contents

### 1. Shard-registered compiled objects (`research/data-windows/agy-assets-closure-data.json`)
- **30 compiled objects (`722 B` raw-equal, `1` `.rela.dyn` `R_X86_64_RELATIVE` slot audited, `0` overlaps)** covering **30 / 37** net uncovered direct refs (with `0x7bc384` `"USDT0"` covering both `0x7bc384` and `0x7bc388`) + **1 / 1** pointer-reached `.rodata` string (`0x434c18`):
  - **1** `.rodata` pointer-reached `core::panic::Location` filename (`38 B`: `0x434c18`, `"l1/src/dex_registry/clearinghouses.rs\0"`, reached via registered `0x648b990`/`0x648b9a8`)
  - **4** `.rodata` `format_args!` template strings (`214 B`: `0x43bd12`, `0x449121`, `0x44caf1`, `0x44e7da`)
  - **5** `.rodata` SIMD / 4-byte constants (`68 B`: `0x4509d0` `"Liquidated Isola"`, `0x453170` `"Liquidated Cross"`, `0x455800` `[0xbbbbbbbb_u32, 0, 0, 0]`, `0x4561a0` `"uidated Isolated"`, `0x45a0b0` `"USDC"`)
  - **3** `.rodata` LLVM relative switch jump tables (`60 B`: `0x5f2b30` [4 entries, `0x269b140`], `0x657d40` [7 entries, `0x30177a0`, `drop_in_place` classes `(0,0,1,1,1,2,2)`], `0x9351f4` [4 entries, `0x57cbe30`]; every 4-byte `fn_va + bo - jt_va` entry and compiled switch arm-equivalence class verified)
  - **16** `.rodata` serde field-name, error, token, and description string literals (`318 B`, covering 17 direct refs including `0x7bc384`+`0x7bc388` `"USDT0"`)
  - **1** `.data.rel.ro` object with comparable non-relocation bytes (`24 B`, `1` `.rela.dyn` `R_X86_64_RELATIVE` slot audited):
    - `0x6486c48` (`24 B`, `0x433d850`): `core::panic::Location` `/home/ubuntu/hl/code_Mainnet/z_vendor/indexmap/src/map/core/entry.rs:186:22` (`+0 -> 0x44b746`, already covered in `dep-vendored-crates-foundation-data-objects-crate-builds.json`)

### 2. Pointer-only `.data.rel.ro` objects (`records.json["pointer_only_records"]`)
- **7 compiled pointer-only `.data.rel.ro` objects (`88 B`, `11` `.rela.dyn` `R_X86_64_RELATIVE` slots, `0` non-relocation bytes)** covering **7 / 38** net uncovered direct refs:
  - **5 × 8 B `std::thread::local::LocalKey<Cell<(u64, u64)>>`** (`40 B`, `5` `.rela.dyn` slots):
    - `0x641ce88 -> 0x1879450`, `0x6420040 -> 0x1d92440`, `0x64624c8 -> 0x3000c80`, `0x647b330 -> 0x3f1a8a0`, `0x64978f0 -> 0x484e0a0` (all 5 `.text` targets already registered in `research/byte-windows.json` + shards)
  - **2 × 24 B `MarginMode` 3-entry variant name pointer tables** (`48 B`, `6` `.rela.dyn` slots):
    - `0x6440cf8` (`0x28ddb10`) -> `[0x5fe8ed ("normal"), 0x5feb14 ("noCross"), 0x5feb1b ("strictIsolated")]` (paired with registered length table `0x5ffe60`)
    - `0x64a8108` (`0x53a7350`) -> `[0x93a379 ("normal"), 0x93a37f ("noCross"), 0x93a386 ("strictIsolated")]` (paired with registered length table `0x925610`)
    - All 6 `.rodata` targets are already covered in `research/data-windows.json`.
- Because 100% of bytes in these 7 objects are covered by `R_X86_64_RELATIVE` relocations (`0` non-relocation bytes), `tools/byte_progress.py` (`len(masks) < len(target)`) excludes pointer-only tables from `research/data-windows/*.json`. Following `RE-007-node115-agy-dex-registry-data-closure` and `RE-009-node115-agy-storage-data-wave4`, they are compiled from `src.rs` and verified in `records.json` + `verify.py` without shard entries.

### 3. Upstream and cross-shard literals excluded to avoid overlap
- **2 / 40** direct refs (`0x7c87ef` and `0x7c87ff` in `0x2bfad60`) are already covered by `research/data-windows/agy-action-dispatch-closure-data.json` (`node115-agy-action-dispatch-data-7c87ef`, `[0x7c87ef..0x7c8803)`, `20 B`) and are excluded here for 0 cross-shard overlap.
- **1 / 40** direct ref (`0x7bbfcf`, 20-byte dead address) landed upstream on `origin/main` (`d96a7a8fc0`) as `node115-assets-data-7bbfcf` and is excluded here for 0 overlap.

## Verification

```bash
(cd research/work-items/RE-004-node115-agy-assets-data-closure && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-004-node115-agy-assets-data-closure/verify.py --self-test
python3 -B research/work-items/RE-004-node115-agy-assets-data-closure/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_agy_assets_data_closure_115.py -v
```
