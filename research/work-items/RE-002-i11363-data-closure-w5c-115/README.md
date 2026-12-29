# RE-002 #11363 node #115: Wave 5 Track B Part 3 data closure (`evm` `#3918`)

- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- **Tracking:** `Part of #11363` (Pillar 4 data closure for `evm` `#3918`). **No gate change.**
- **Disjointness:** Strictly disjoint from all `774` wired shards on `bdf0209e0` AND from both `data-closure-w5-115.json` (`25` objects) and `data-closure-w5b-115.json` (`207` objects), so `w5`, `w5b`, and `w5c` merge cleanly in any order with `0` overlaps.
- **Toolchain:** offline `rustc 1.95.0 (59807616e 2026-04-14)` (`--target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0 --crate-type=lib --emit=obj`). Zero Cargo, zero crates.io dependencies, `#![forbid(unsafe_code)]`, zero target byte transplantation, dual clean offline builds verified bit-for-bit (`pass A == pass B`) across all `8` compilation units (`src.rs` + `7` `loc_*.rs` probes).

## Summary & Before/After Coverage

Audited against all `774` wired shards (`218,559` node #115 data windows) in `research/data-windows.json` (plus `w5` and `w5b`) and `RE-011-node115-evm-binary-inventory/data.tsv` (`1,415` file-backed rows):

| Section | Before: Uncovered Registrable Refs | Registered Here (Objects / Bytes / Direct Refs + Ptr-Reached) | After: Remaining Registrable Refs | Rule-4 Pointer-Only `.data.rel.ro` Audited |
| --- | ---: | ---: | ---: | ---: |
| `.rodata` | 32 | 37 / 1,039 B / 32 + 6 | **0** | 0 |
| `.data.rel.ro` | 14 | 13 / 344 B / 14 + 0 | **0** | 7 (`280 B`, `35` slots) |
| `.data` | 3 | 3 / 96 B / 3 + 0 | **0** | 0 |
| **Total (`evm` `#3918`)** | **49** | **53 / 1,479 B / 49 + 6** | **0** | **7 (`280 B`, `35` `R_X86_64_RELATIVE` slots)** |

`evm` (`#3918`) reaches **0 remaining Rule-4-eligible uncovered data objects** against `RE-011-node115-evm-binary-inventory/data.tsv`.

## Contents

### 1. Shard-Registered Compiled Objects (`research/data-windows/data-closure-w5c-115.json`)
**53 compiled objects (`1,479 B` raw-equal, `21` `.rela.dyn` `R_X86_64_RELATIVE` slots audited, `0` internal overlaps, `0` cross-shard overlaps across all `775` wired shards + `w5` + `w5b`)**:

- **`.rodata` (`37` objects, `1,039 B`, covering `32` direct refs + `6` pointer-reached `Location` filenames)**:
  - **`9` LLVM relative switch jump tables (`220 B`)** across `4` distinct arm-equivalence patterns (`4`-distinct, `5`-distinct, `5` `(0,1,2,3,2)`, `17`-distinct), every entry verified against exact `#115` `.eh_frame_hdr` FDE instruction starts.
  - **`3` Keccak-256 `RawAction(address,bytes)` topic digest constants (`64 B`)** compiled cleanly via `const fn keccak256_short` in `src.rs`: `0x456520` (`16 B` lo half), `0x453180` (`16 B` hi half), `0x458200` (`32 B` full digest covering `0x458207`).
  - **`11` EVM SIMD / numeric / system-address constants (`216 B`, covering `12` direct refs)**: `"Wrapped HYPE"`/`"WHYPE"` byte-reversed 16 B constants (`0x4513f0`, `0x456540`), `b"3333"`/`b"UUUU"` 16 B prefixes (`0x452100`, `0x4524f0`), `24_u32` (`0x45a0b4`), `[112,104,120,136,120]` (`0x602d58`), `[0,1,0,3,0,4]` (`0x7a1798`), EVM precompile address `0x0000...0814` (`0x7c6190`, covering `0x7c6190` + `0x7c61a0`), and system contract addresses `0x2222...`, `0x3333...`, `0x5555...` (`0x7caac9`, `0x7cab27`, `0x7cab3b`).
  - **`8` string literals (`177 B`)**: `"TransactionSignedWire"` (×2), `"Uint conversion error"`, `"no current suffix offset"`, `"topic list length mismatch"`, `"RawAction(address,bytes)"`, `"transaction id overflow"`, `"utils::abi_decode"`.
  - **`6` pointer-reached NUL-terminated `core::panic::Location` filenames (`362 B`)** compiled cleanly via `loc_*.rs` with `--remap-path-prefix`: `0x432efb`, `0x435b5a`, `0x435c90`, `0x43ad8a`, `0x43e262`, `0x442470`.
- **`.data.rel.ro` (`13` objects, `344 B`, covering `14` direct refs, `15` `.rela.dyn` slots)**:
  - `2 × 32 B` `[&'static str; 2] = ["signature", "transaction"]` (`0x642d2f0`, `0x648d9b8`, `4` slots).
  - `1 × 32 B` `dyn Trait` 1-method vtable `(drop=None, size=24, align=8, m0=0x2a02a00)` (`0x6443e18`, `1` slot).
  - `1 × 32 B` `EmptyRawTableShape` (`0x64a9948`, covering `0x64a9948` & `0x64a9958`, `+0 -> 0x450150` `EMPTY_GROUP` + `24` zero bytes, `1` slot).
  - `9 × 24 B` `core::panic::Location` structs (`216 B`, `9` slots) compiled genuinely via `core::panic::Location::caller()` across `7` `loc_*.rs` probes (`0x6443ca8`, `0x646e200`, `0x646e218`, `0x646e230`, `0x646e248`, `0x646e260`, `0x648f510`, `0x64a88e0`, `0x64bf0e0`), 100% of filename pointer targets registered.
- **`.data` (`3` objects, `96 B`, `6` `.rela.dyn` slots, `16` non-relocation bytes each)**:
  - `0x64fd8f8` (`len=544`), `0x64fd918` (`len=122`), `0x64fd938` (`len=2041`): `32 B` static `Bytes` headers compiled cleanly into writable `.data` via `core::sync::atomic::AtomicUsize` under `#![forbid(unsafe_code)]`. Their `+0` relocation targets the audited `40 B` `bytes::Bytes` custom vtable `0x646e188` (all `5/5` `.text` targets registered in `research/byte-windows.json`), and their `+8` relocation targets the `.rodata` addresses (`0x7a08f9`, `0x7a0b31`, `0x7a0be5`) of the embedded EVM system contract bytecodes (which are NOT copied into this packet).

### 2. Rule-4 Pointer-Only `.data.rel.ro` Objects (`records.json["pointer_only_records"]`)
All **7** remaining uncovered `evm` `.data.rel.ro` objects (`0x6403fc0`, `0x6404008`, `0x64040c0`, `0x64040e8`, `0x6441d98`, `0x6485430`, `0x64bf1c0`: `7 × 40 B = 280 B`, `35` `R_X86_64_RELATIVE` slots, `0` non-relocation bytes) are `bytes::Bytes` 5-fn-pointer custom vtables. Because 100% of their bytes are relocation slots, `tools/byte_progress.py` (`len(masks) < len(target)`) strictly excludes them from `research/data-windows/*.json`. Their `40 B` shape is compiled in `src.rs`, all `35/35` `.rela.dyn` slots are audited against `#115`, and **100% (`35/35`)** of their `.text` targets are verified registered in `research/byte-windows.json`.

## Limits & Scope
- Scoped strictly to selected node `#115` file-backed data windows; does not claim whole-module or whole-node equivalence and makes no change to `research/progress.json`.
- The three `.data` static `Bytes` headers (`0x64fd8f8`, `0x64fd918`, `0x64fd938`) verify the `32 B` header bytes and `.rela.dyn` slots only; the embedded Solidity contract bytecode payloads at `.rodata` `0x7a08f9` (`544 B`), `0x7a0b31` (`122 B`), and `0x7a0be5` (`2,041 B`) are not copied or registered here.

## Verification
```bash
(cd research/work-items/RE-002-i11363-data-closure-w5c-115 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-002-i11363-data-closure-w5c-115/verify.py --rebuild --self-test
python3 -B -m unittest -v tests/test_data_closure_w5c_115.py
make verify
```
