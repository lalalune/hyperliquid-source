# RE-011 #3918 node #115: Wave 1 Data Closure for component `evm`

- **Target:** Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- **Component:** `evm`.
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)` (`--target x86_64-unknown-linux-gnu --edition=2021 -Copt-level=3 -Coverflow-checks=on -Csymbol-mangling-version=v0 -Cdebuginfo=0`), zero-Cargo, `#![forbid(unsafe_code)]`, offline clean-room compilation (`harness/probe.rs` and `harness/locs/{hash,evm_db,evm_state}.rs`). Zero byte transplantation.
- **Scope:** compiles and verifies **124 data objects (`2,777 B`, `56` `.rela.dyn` `R_X86_64_RELATIVE` slots audited, `0` internal overlaps, `0` overlaps against `research/data-windows.json` and all wired/staged shards)** covering **176 / 176** previously uncovered data references across the 614 registered first-party `evm` windows plus the **3** pointer-reached `.rodata` filename strings of newly added `core::panic::Location` structs.

## Breakdown (`records.json` + `data.bin`: 124 objects, 2,777 B)

- **`.rodata` (`108` objects, `1,401 B`, raw-equal):**
  - `3` pointer-reached `Location` filename strings (`61 B`): `0x432d07` (`l1/src/evm/hash.rs`), `0x435c78` (`l1/src/evm/evm_state.rs`), `0x436b72` (`l1/src/evm/evm_db.rs`), emitted via `--remap-path-prefix` from `harness/locs/`.
  - `4` 32-byte SIMD/B256/U256 constants (`128 B`, covering 8 dual-`xmm` refs): `0x457580` (`B256_HASH_1`), `0x4582a0` (`"Wrapped HYPE"` Solidity slot), `0x458560` (`B256_HASH_2`), `0x458780` (`"WHYPE"` Solidity slot).
  - `1` 8-byte `f64` constant (`0x4599c8`, `-1e14_f64`), `1` 15-byte `SpecId -> PrecompileSpecId` lookup table (`0x606f1f`), and `1` 11-byte Rust `format_args!` template (`0x7a08ee`, `write!(out, "{a}.{b:0width$}", width = 5)`).
  - `30` LLVM relative switch jump tables (`600 B`, 4/5/6-entry tables; every 4-byte block offset verified against `fn_va + bo - jt_va == i32_entry` and exact referencing FDE bounds).
  - `68` UTF-8 string literals (`578 B`: serde field/struct/variant names and error strings).
- **`.data.rel.ro` (`12` objects, `1,312 B`, `52` `.rela.dyn` slots audited):**
  - `1` HyperEVM read-precompile table (`0x646e4e0..0x646e780`, `672 B`, 21 x 32 B entries covering 42 refs, `21` `.rela.dyn` FDE pointers).
  - `1` HyperEVM scaled-precompile table (`0x6492f30..0x6493048`, `280 B`, 7 x 40 B entries covering 7 refs, `7` `.rela.dyn` FDE pointers).
  - `5` `core::panic::Location` structs (`120 B`, `5` `.rela.dyn` filename pointers to `.rodata`): `0x646e800` (`hash.rs:68:27`), `0x646e818` (`evm_db.rs:189:67`), `0x646ec68` (`evm_db.rs:91:14`), `0x646ec80` (`evm_db.rs:94:14`), `0x648be28` (`evm_state.rs:183:9`).
  - `1` `LazyLock::force` `FnMut` vtable (`0x64936c0`, `40 B`, `size=8, align=8, drop=None`, `2` `.rela.dyn` FDE pointers).
  - `1` `dyn Debug` vtable (`0x6484140`, `32 B`, `size=112, align=16`, `2` `.rela.dyn` FDE pointers) — verified here and excluded from `agy-evm-closure-data.json` because it is already staged in `research/data-windows/agy-infoapi-closure-data.json`.
  - `3` all-pointer `bytes::Bytes` 5-slot `Vtable`s (`0x64040c0`, `0x64040e8`, `0x6485430`; `120 B`, `15` `.rela.dyn` FDE pointers) — verified in `records.json` + `data.bin` + `verify.py` and excluded from `agy-evm-closure-data.json` per `tools/byte_progress.py` (`len(masks) < len(target)`).
- **`.data` (`4` objects, `64 B`, `4` `.rela.dyn` slots audited):**
  - `4` 16-byte `std::sync::LazyLock` chain-spec statics (`0x64fda40..0x64fda80`, covering 8 refs; initializer FDE ptr at `+0`, `Once` state `3` incomplete at `+8`).

## Registry Shard (`research/data-windows/agy-evm-closure-data.json`)

- Registers **120** data windows (**`2,625 B`**, **`39`** `.rela.dyn` `R_X86_64_RELATIVE` slots, all using `{"path", "pointer"}` format and passing `tools/byte_progress.compare_data` with `raw_equal=True, relocation_qualified=True` and `0` overlaps across all wired and staged shards).

## Verification

```bash
(cd research/work-items/RE-011-node115-agy-evm-data-closure && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-node115-agy-evm-data-closure/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_agy_evm_data_closure_115.py -v
```
