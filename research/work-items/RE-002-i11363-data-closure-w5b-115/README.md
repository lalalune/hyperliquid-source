# RE-002 #11363 node #115: Wave 5 Track B Part 2 data closure (`action-dispatch`, `abci`)

- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- **Tracking:** `Part of #11363` (cross-component Pillar 4 data closure for `action-dispatch` `#3924` and `abci` `#3923`). **No gate change.**
- **Disjointness:** Strictly disjoint from all `774` wired shards on `bdf0209e0` AND from `data-closure-w5-115.json` (`25` objects across `dex-registry`/`assets`/`l1-shared`/`evm-rpc`), so `w5` and `w5b` merge cleanly in any order with `0` overlaps.
- **Toolchain:** offline `rustc 1.95.0 (59807616e 2026-04-14)` (`--target=x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0 --crate-type=lib --emit=obj`). Zero Cargo, zero crates.io dependencies, `#![forbid(unsafe_code)]`, zero target byte transplantation, dual clean offline builds verified bit-for-bit (`pass A == pass B`).

## Summary & Before/After Coverage

Audited against all `774` wired shards (`218,559` node #115 data windows) in `research/data-windows.json` (plus the `25` objects in `data-closure-w5-115.json`) and each component's binary-inventory `data.tsv`:

| Component | Issue | Before: Uncovered Registrable Refs | Registered Here (Objects / Bytes / Direct Refs + Ptr-Reached) | After: Remaining Registrable Refs | Rule-4 Pointer-Only `.data.rel.ro` Audited |
| --- | --- | ---: | ---: | ---: | ---: |
| `action-dispatch` | `#3924` | 98 | 93 / 5,967 B / 98 + 2 | **0** | 0 |
| `abci` | `#3923` | 114 | 114 / 2,472 B / 114 + 0 | **0** | 2 (`0x648e5d8`, `0x648e5e8`: 32 B, 4 slots) |
| **Total** | `#11363` | **212** | **207 / 8,439 B / 212 + 2** | **0** | **2 (`32 B`, `4` `R_X86_64_RELATIVE` slots)** |

Both `action-dispatch` (`#3924`) and `abci` (`#3923`) reach **0 remaining Rule-4-eligible uncovered data objects** against their `binary-inventory/data.tsv`.

## Contents

### 1. Shard-Registered Compiled Objects (`research/data-windows/data-closure-w5b-115.json`)
**207 compiled objects (`8,439 B` raw-equal, `61` `.rela.dyn` `R_X86_64_RELATIVE` slots audited, `0` internal overlaps, `0` cross-shard overlaps across all `775` wired shards + `w5`)**:

- **`action-dispatch` (`93` objects, `5,967 B`, covering `98` direct refs + `2` pointer-reached refs)**:
  - **`40` `.rodata` LLVM relative switch jump tables (`4,504 B`)** across `17` distinct arm-equivalence patterns (sizes `4`, `5`, `6`, `7`, `15`, `16`, `18`, `24`, and `92`-entry `Action` enum dispatch tables), every entry verified against exact `#115` `.eh_frame_hdr` FDE instruction starts and `fn_va + block_offset - jt_va == i32_entry`.
  - **`2` `.rodata` Rust 1.95.0 `format_args!` templates (`19 B`)**: `0x458ca8` (`8 B`, `format_args!("{x:.p$}")`) and `0x7d310d` (`11 B`, `format_args!("0x{x:0>64}")`).
  - **`1` `.rodata` `bs58::Alphabet::BITCOIN` table (`186 B`)**: `0x7d3118` (`128 B` ASCII decode + `58 B` encode table compiled cleanly via `const fn`).
  - **`7` `.rodata` numeric / byte-fill / epoch constants (`140 B`, covering `10` direct refs)**: `0x454b30` (`[0u64, 28u64]`), `0x7c9820` (`[128, 120, 136, 152, 136]`), `0x5ff7b8` & `0x924f14` (`chrono::NaiveDateTime` UNIX epoch `[0x00f6401a_u32, 0, 0]`), `0x60e8f0` & `0x928d27` (`Address::ZERO [0u8; 20]`, each covering both its 16 B + 4 B SIMD loads), and `0x7c87ef` (`[b'"'; 20]`, covering `0x7c87ef` + `0x7c87ff`).
  - **`26` `.rodata` error/serde string literals (`438 B`, covering `28` direct refs + `2` pointer-reached enum names)**: includes `4` merged SIMD-split string literals (`"Staking user has no staked HYPE"` × 2, `"Trading user is not linked to this user."` × 2) and the `2` pointer-reached enum names (`0x9170f4` `"FActionSuccess"`, `0x93806a` `"FSignedActionResult"`).
  - **`17` `.data.rel.ro` 40-byte `SerdeVariantDesc` structs (`680 B`, `34` `R_X86_64_RELATIVE` slots, `24` non-relocation bytes each)**: `15` `FActionSuccess` variants (`0x649c4f8..0x649c750`) + `2` `FSignedActionResult` variants (`0x64b6678..0x64b66c8`), 100% of string pointer targets covered.
- **`abci` (`114` objects, `2,472 B`, covering `114` direct refs)**:
  - **`2` `.rodata` Rust 1.95.0 `format_args!` templates (`161 B`)**: `0x444d86` (`40 B`) and `0x44c993` (`121 B`).
  - **`2` `.rodata` 5-entry LLVM relative switch jump tables (`40 B`)**: `0x926ba8` (`0x5575680`) and `0x926bbc` (`0x5575f60`).
  - **`95` `.rodata` serde field, log, path, and assertion string literals (`1,743 B`)**.
  - **`15` `.data.rel.ro` objects (`528 B`, `27` `R_X86_64_RELATIVE` slots, all with `>= 8` non-relocation bytes)**:
    - `1` × `16 B` `&'static str` fat pointer (`0x64510f0` `"visor_abci_state"`, `len=16`).
    - `6` × `32 B` `dyn Trait` 1-method vtables (`0x642d708`, `0x6437600`, `0x643ba60`, `0x643ba80`, `0x64bcc40`, `0x64bcc60`).
    - `8` × `40 B` `dyn Trait` 2-method vtables (`0x643df88`, `0x644da30`, `0x6467e58`, `0x6469148`, `0x6469210`, `0x6469b48`, `0x6469c88`, `0x64a6250`).
    - **100% (`27/27`)** of `.text`/`.rodata` pointer targets are verified registered in `research/byte-windows.json` / `research/data-windows.json`.

### 2. Rule-4 Pointer-Only `.data.rel.ro` Objects (`records.json["pointer_only_records"]`)
Because 100% of bytes in these **2 `abci` `.data.rel.ro` objects (`32 B`, `4` `R_X86_64_RELATIVE` slots, `0` non-relocation bytes)** are relocation slots (`0x648e5d8` -> `[0x459280, 0x648e1f0]`, `0x648e5e8` -> `[0x459348, 0x648e1f0]`), `tools/byte_progress.py` (`len(masks) < len(target)`) strictly excludes them from `research/data-windows/*.json`. Their 16-byte pointer-pair shape is compiled from `src.rs`, all `4/4` `.rela.dyn` slots are audited against `#115`, and **100% (`4/4`)** of their targets are verified registered in `research/data-windows.json`.

## Limits & Scope
- Scoped strictly to selected node `#115` file-backed data windows; does not claim whole-module or whole-node equivalence and makes no change to `research/progress.json`.
- Jump tables verify exact LLVM arm-equivalence classes compiled from `src.rs` plus exact `fn_va + block_offset - jt_va == i32_entry` placement against `#115` FDE instruction starts; callers include both registered and still-open component functions.

## Verification
```bash
(cd research/work-items/RE-002-i11363-data-closure-w5b-115 && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-002-i11363-data-closure-w5b-115/verify.py --rebuild --self-test
python3 -B -m unittest -v tests/test_data_closure_w5b_115.py
make verify
```
