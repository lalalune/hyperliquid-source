# RE-002 #11363 node #115: Wave 5 Track B multi-component data closure (`dex-registry`, `assets`, `l1-shared`, `evm-rpc`)

- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- **Tracking:** `Part of #11363` (cross-component data closure across `dex-registry` `#3920`, `assets` `#3908`, `l1-shared` `#3914`, and `evm-rpc` `#3922`). **No gate change.**
- **Toolchain:** offline `rustc 1.95.0 (59807616e 2026-04-14)` (`--target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0 --crate-type=lib --emit=obj`). Zero Cargo, zero crates.io dependencies, `#![forbid(unsafe_code)]`, zero target byte transplantation, dual clean offline builds verified bit-for-bit (`pass A == pass B`).

## Summary & Before/After Coverage

Audited against all `774` wired shards (`218,559` node #115 data windows) in `research/data-windows.json` and each component's binary-inventory `data.tsv`:

| Component | Issue | Before: Uncovered Registrable Refs | Registered Here (Objects / Bytes / Refs) | After: Remaining Registrable Refs | Rule-4 Pointer-Only `.data.rel.ro` Audited |
| --- | --- | ---: | ---: | ---: | ---: |
| `dex-registry` | `#3920` | 5 | 5 / 160 B / 5 | **0** | 8 (5 shared `LocalKey` + 3 `SubDeployerVariant` 64 B tables) |
| `assets` | `#3908` | 1 | 1 / 8 B / 1 | **0** | 7 (5 shared `LocalKey` + 2 `MarginMode` 24 B tables) |
| `l1-shared` | `#3914` | 2 | 2 / 32 B / 2 | **0** | 5 (5 shared `LocalKey`) |
| `evm-rpc` | `#3922` | 18 | 17 / 435 B / 18 | **0** | 6 (`0x6445a70` 24 B table + 5 × 40 B `bytes::Bytes` vtables) |
| **Total (deduped)** | `#11363` | **26** | **25 / 635 B / 26** | **0** | **16 unique (`504 B`, `63` `R_X86_64_RELATIVE` slots)** |

Every one of the four components reaches **0 remaining Rule-4-eligible uncovered data objects** against its `binary-inventory/data.tsv`.

## Contents

### 1. Shard-Registered Compiled Objects (`research/data-windows/data-closure-w5-115.json`)
**25 compiled objects (`635 B` raw-equal, `1` `.rela.dyn` `R_X86_64_RELATIVE` slot audited, `0` internal overlaps, `0` cross-shard overlaps across all `775` wired shards)** covering **26** previously uncovered direct data refs:

- **`dex-registry` (`5` `.rodata` objects, `160 B`)**:
  - `0x608b08` (`64 B`, `0x2ba4330`) & `0x7cd098` (`64 B`, `0x444e060`): twin 16-entry LLVM relative switch jump tables with arm-equivalence classes `(0,1,2,3,4,5,6,7,8,9,4,10,11,12,4,13)`.
  - `0x924dbf` (`5 B`, `"books"`), `0x924dc4` (`15 B`, `"funding_tracker"`), `0x924dd3` (`12 B`, `"twap_tracker"`): serde field string literals (`0x535ec80`).
- **`assets` (`1` `.rodata` object, `8 B`)**:
  - `0x4597b8` (`8 B`, `1209600.0_f64` = 14 days in seconds, `0x38d9ee0`).
- **`l1-shared` (`2` `.rodata` objects, `32 B`)**:
  - `0x60920c` (`16 B`, `0x2bb7270`): 4-entry LLVM relative switch jump table, classes `(0,1,2,3)`.
  - `0x927af8` (`16 B`, `0x55defd0`): 4-entry symmetric LLVM relative switch jump table, classes `(0,1,1,0)`.
- **`evm-rpc` (`16` `.rodata` objects `403 B` + `1` `.data.rel.ro` object `32 B` = `17` objects, `435 B`, `18` uncovered refs)**:
  - `5` Rust 1.95.0 `format_args!` template strings (`179 B`, `0x17480e0`): `0x4307cd` (`18 B`), `0x43ddfc` (`45 B`), `0x4411be` (`25 B`), `0x443e71` (`53 B`), `0x443ea6` (`38 B`).
  - `5` consecutive LLVM relative switch jump tables (`84 B`, `0x17480e0`): `0x4804ac` (`16 B`), `0x4804bc` (`20 B`, 5 entries), `0x4804d0` (`16 B`), `0x4804e0` (`16 B`), `0x4804f0` (`16 B`).
  - `5` string literals (`116 B`, `0x17480e0`): `0x4806a1` (`"https://rpc.hyperliquid-testnet.xyz/evm"`), `0x4806c8` (`"https://rpc.hyperliquid.xyz/evm"`), `0x4806fd` (`"Content-Type"`), `0x480709` (`"%Y-%m-%dT%H:%M:%S%.3fZ"`), `0x4807f9` (`"content-type"`).
  - `1` `[usize; 3]` length lookup table (`24 B`, `0x2a07040`): `0x602e58` (`[28, 36, 28]`, paired with EIP-7702 error string pointer table `0x6445a70`).
  - `1` `.data.rel.ro` `EmptyRawTableShape` (`32 B`, `0x17480e0`): `0x640f180` (`+0x0 -> 0x450150` `EMPTY_GROUP` `[0xff; 16]`, already registered in `research/data-windows/i11363-data-objects-harnesses-w1.json`, plus `24` non-relocation zero bytes; covers both `0x640f180` and `0x640f190` in `evm-rpc/data.tsv`).

### 2. Rule-4 Pointer-Only `.data.rel.ro` Objects (`records.json["pointer_only_records"]`)
Because 100% of bytes in these **16 unique `.data.rel.ro` objects (`504 B`, `63` `R_X86_64_RELATIVE` slots, `0` non-relocation bytes)** are relocation slots, `tools/byte_progress.py` (`len(masks) < len(target)`) strictly excludes them from `research/data-windows/*.json`. All four object shapes are compiled from `src.rs`, every `.rela.dyn` slot is audited against `#115`, and **100% (`63/63`)** of their pointer targets are verified registered in `research/byte-windows.json` or `research/data-windows.json`:

- **5 × 8 B** `LocalKey<Cell<(u64, u64)>>` (`40 B`, `5` `.text` slots, shared across `dex-registry`/`assets`/`l1-shared`): `0x641ce88`, `0x6420040`, `0x64624c8`, `0x647b330`, `0x64978f0`.
- **3 × 64 B** `SubDeployerVariant` 8-entry `&str` pointer tables (`192 B`, `24` `.rodata` slots, `dex-registry`): `0x644f608` (`0x2bc71a0`), `0x648e110` (`0x44a48f0`), `0x64ab8e8` (`0x54a1340`).
- **2 × 24 B** `MarginMode` 3-entry `&str` pointer tables (`48 B`, `6` `.rodata` slots, `assets`): `0x6433cd0` (`0x25132f0`), `0x64a1fc8` (`0x4fecdb0`).
- **1 × 24 B** EIP-7702 error 3-entry `&str` pointer table (`24 B`, `3` `.rodata` slots, `evm-rpc`): `0x6445a70` (`0x2a07040`, paired with registered `0x602e58`).
- **5 × 40 B** `bytes::Bytes` 5-fn-pointer custom vtables (`200 B`, `25` `.text` slots, `evm-rpc`): `0x6403fc0`, `0x6404008`, `0x64040c0`, `0x64040e8`, `0x6453c10` (`0x17480e0`).

## Limits & Scope
- Scoped strictly to selected node `#115` file-backed data windows; does not claim whole-module or whole-node equivalence and makes no change to `research/progress.json`.
- Jump tables verify exact LLVM arm-equivalence classes from `src.rs` plus exact `fn_va + block_offset - jt_va == i32_entry` placement against `#115`; the 9 jump-table callers include both registered (`0x2ba4330`, `0x444e060`) and still-open (`0x17480e0`, `0x2bb7270`, `0x55defd0`) functions.

## Verification
```bash
(cd research/work-items/RE-002-i11363-data-closure-w5-115 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-002-i11363-data-closure-w5-115/verify.py --rebuild --self-test
python3 -B -m unittest -v tests/test_data_closure_w5_115.py
make verify
```
