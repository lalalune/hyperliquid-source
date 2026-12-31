# RE-002 #11363 node #115: Wave 5 Track B Part 4 data closure (`info-api`, `orderbook`, `risk`)

- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- **Tracking:** `Part of #11363` (cross-component Pillar 4 data closure for `info-api` `#3921`, `orderbook` `#3915`, and `risk` `#3916`). **No gate change.**
- **Disjointness:** Strictly disjoint from all `774` wired shards on `bdf0209e0` AND from `w5` (`25` objects), `w5b` (`207` objects), and `w5c` (`53` objects), so all four Wave 5 Track B shards (`515` objects, `19,867 B`) merge cleanly in any order with `0` overlaps.
- **Toolchain:** offline `rustc 1.95.0 (59807616e 2026-04-14)` (`--target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0 --crate-type=lib --emit=obj`). Zero Cargo, zero crates.io dependencies, `#![forbid(unsafe_code)]`, zero target byte transplantation, dual clean offline builds verified bit-for-bit (`pass A == pass B`) across both compilation units (`src.rs` + `loc_indexmap.rs`).

## Summary & Before/After Coverage

Audited against all `774` wired shards (`218,559` node #115 data windows) in `research/data-windows.json` (plus `w5`, `w5b`, `w5c`) and each component's `binary-inventory/data.tsv`:

| Component | Issue | Before: Uncovered Registrable Refs | Registered Here (Primary Objects / Bytes / Direct + Ptr-Reached) | After: Remaining Registrable Refs | Rule-4 Pointer-Only `.data.rel.ro` Audited |
| --- | --- | ---: | ---: | ---: | ---: |
| `info-api` | `#3921` | 11 | 11 / 244 B / 11 + 0 | **0** | 6 (`5 × 40 B` `bytes::Bytes` vtables + `440 B` `InfoRequest` table) |
| `orderbook` | `#3915` | 75 (`7` shared w/ `info-api`) | 72 / 1,542 B / 68 + 4 | **0** | 5 (`5` shared `LocalKey`) |
| `risk` | `#3916` | 148 (`5` shared w/ `orderbook`) | 147 / 7,528 B / 143 + 7 | **0** | 8 (`5` shared `LocalKey` + `3` string pointer tables `328 B`) |
| **Total (deduped)** | `#11363` | **222 unique** | **230 / 9,314 B / 222 + 11** | **0** | **14 unique (`1,008 B`, `126` `R_X86_64_RELATIVE` slots)** |

All three components (`info-api`, `orderbook`, `risk`) reach **0 remaining Rule-4-eligible uncovered data objects** against their `binary-inventory/data.tsv`.

## Contents

### 1. Shard-Registered Compiled Objects (`research/data-windows/data-closure-w5d-115.json`)
**230 compiled objects (`9,314 B` raw-equal, `61` `.rela.dyn` `R_X86_64_RELATIVE` slots audited, `0` internal overlaps, `0` cross-shard overlaps across all `775` wired shards + `w5` + `w5b` + `w5c`)**:

- **`.rodata` (`194` objects, `7,954 B`)**:
  - **`13` `risk` Rust 1.95.0 `format_args!` templates (`791 B`)**: `0x430b54`..`0x44dc1c`.
  - **`29` LLVM relative switch jump tables (`2,808 B`)** across `12` distinct arm-equivalence patterns (sizes `4`, `5`, `6`, `7`, `10`, `18`, `33`, `50`, and `225`-entry switches), every entry verified against exact `#115` `.eh_frame_hdr` FDE instruction starts.
  - **`1` `const fn` `f64[256]` repeated-multiplication powers-of-10 table (`2,048 B`)**: `0x643528` (`x = 1.0; loop { out[i] = x; x *= 10.0; }`, 0 diffs across all 256 IEEE-754 doubles).
  - **`13` float / lookup-table / address / epoch constants (`221 B`)**: `[0.5, 0.5]` (`0x451960`), `[f64::MAX / 2.0; 2]` (`0x455220`), `-0.2_f64` (`0x458fe8`), `1.001_f64` (`0x459220`), `[0xff; 20]` (`0x7baea9`), `chrono::NaiveDateTime` UNIX epoch `[0x00f6401a_u32, 0, 0]` (`0x7bd538` covering `0x7bd538` & `0x7bd540`), `3 × bool[11]` tables (`0x5eb35c`, `0x5f746d`, `0x93edef`), and `4 × u8[27]` tables (`0x5ee465`, `0x5ee480`, `0x93867f`, `0x93869a`).
  - **`138` string literals (`2,086 B`)**: `127` direct refs + `11` pointer-reached `.rodata` strings (`"BUG:"`, 6 `"struct ..."` Expecting messages, and `"resting_sz"`/`"orig_sz"`/`"priority_rate"`/`"oid"` reached by `0x648be80`).
- **`.data.rel.ro` (`35` objects, `1,296 B`, `60` `.rela.dyn` slots)**:
  - `7 × 16 B` `&'static str` fat pointers (`0x6422098`, `0x6422108`, `0x6422418`, `0x647d350`, `0x647d3c0`, `0x647d6c8`, `0x648bb88`).
  - `1 × 24 B` `core::panic::Location` (`0x6476660`: `.../indexmap/src/map/core/entry.rs:195:26`, compiled from `loc_indexmap.rs` via `Location::caller()` with `--remap-path-prefix`).
  - `1 × 32 B` `EmptyRawTableShape` (`0x64887a0` covering `0x64887a0` & `0x64887b0`, `+0 -> 0x450150`).
  - `1 × 320 B` `[(&'static str, &'static str); 10]` `BookOrder` serde field alias table (`0x648be80`, `20` relocs, `160` non-reloc bytes).
  - `25` `dyn Trait` vtables (`24 × 32 B` 1-method + `1 × 40 B` 2-method across `7` layout shapes), 100% of `.text` targets registered in `research/byte-windows.json`.
- **`.data` (`1` object, `64 B`, `1` `.rela.dyn` slot, `56` non-relocation bytes)**:
  - `0x64fb8b0` (covering `0x64fb8b0` & `0x64fb8e8`): `std::sync::LazyLock<[u8; 56]>` compiled cleanly from Rust 1.95.0 stdlib (`+0 -> 0x3714110` registered init fn, `+8..+56` zeroed, `+56 = 3` `OnceState::INCOMPLETE`).

### 2. Rule-4 Pointer-Only `.data.rel.ro` Objects (`records.json["pointer_only_records"]`)
Because 100% of bytes in these **14 unique `.data.rel.ro` objects (`1,008 B`, `126` `R_X86_64_RELATIVE` slots, `0` non-relocation bytes)** are relocation slots, `tools/byte_progress.py` (`len(masks) < len(target)`) strictly excludes them from `research/data-windows/*.json`. Every object shape is compiled in `src.rs`, all `126/126` `.rela.dyn` slots are audited against `#115`, and **100% (`126/126`)** of their targets are verified registered in `research/byte-windows.json` or `research/data-windows.json`:

- **5 × 40 B** `bytes::Bytes` custom vtables (`200 B`, `25` `.text` slots, `info-api`): `0x6403fc0`, `0x6404008`, `0x64040c0`, `0x64040e8`, `0x64615e0`.
- **5 × 8 B** `LocalKey<Cell<(u64, u64)>>` (`40 B`, `5` `.text` slots, shared `orderbook`/`risk`): `0x641ce88`, `0x6420040`, `0x64624c8`, `0x647b330`, `0x64978f0`.
- **4** string pointer tables (`768 B`, `96` `.rodata` slots): `0x6460d58` (`440 B`, 55 `InfoRequest` names, `info-api`), `0x6433d38` (`64 B`, 8 slots, `risk`), `0x6494410` (`176 B`, 22 slots, `risk`), `0x64a2010` (`88 B`, 11 slots, `risk`).

## Limits & Scope
- Scoped strictly to selected node `#115` file-backed data windows; does not claim whole-module or whole-node equivalence and makes no change to `research/progress.json`.

## Verification
```bash
(cd research/work-items/RE-002-i11363-data-closure-w5d-115 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-002-i11363-data-closure-w5d-115/verify.py --rebuild --self-test
python3 -B -m unittest -v tests/test_data_closure_w5d_115.py
make verify
```
