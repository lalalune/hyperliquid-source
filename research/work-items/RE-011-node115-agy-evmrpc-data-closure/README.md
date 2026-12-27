# RE-011 node #115: closing the 30 net-new compiled data objects for `evm-rpc` (Pillar 4)

- Target: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- Component: `evm-rpc` (192 first-party raw-equal `.text` windows).
- Scope: registers **30 net-new compiled `rustc 1.95.0` data objects (`865 B`, `0` internal overlaps, `0` overlaps against all existing `origin/main` `d96a7a8fc0` and staged `agy-*.json` node #115 data windows)** after deduplicating `107` spans already landed upstream on `origin/main` (`97` in `fp-evm-rpc-evm-rpc-list-data-1226.json`, `5` in `evm-rpc-dependency-locations-1226.json`, `4` in `foundation-diagnostics.json`, `1` in `dep-vendored-crates-foundation-evm-rpc-list-data-1226.json`) and `4` spans staged in `agy-infoapi-closure-data.json`.
- Combined with `origin/main` + `agy-infoapi-closure-data.json`, file-backed data-reference coverage across the 192 first-party `evm-rpc` windows is **100.00%** with **0** unregistered `.text` vtable slots.
- `.bss` note: `1` GOT-referenced `SHT_NOBITS` `.bss` address (`0x6500190`, referenced by `0x2b215d0` and `0x2b29f80`) is non-file-backed and excluded from `data-windows` per `tools/byte_progress.py` (`s['type'] != 8`).

## Contents
- `24` `.rodata` objects (`673 B`, 100% raw-equal to compiled `src.rs` ELF `.o` sections):
  - `1` native `core::fmt::format_args!` template string
  - `15` string literals / numeric & lookup constants
  - `8` LLVM relative jump tables (every 4-byte block-offset entry verified against `fn_va + block_off - jt_va == i32_entry` and valid instruction starts inside the owning raw-equal `evm-rpc` function)
- `6` `.data.rel.ro` objects (`192 B`, **15** `R_X86_64_RELATIVE` slots audited against `.rela.dyn` and compiled `.rela.data.rel.ro.*`, 8 zero bytes in source and target, zero non-reloc byte diffs, every object has >= 8 non-relocation bytes).
- Clean-room source: `src.rs` compiled offline and deterministically with `rustc 1.95.0 --edition=2021 --target x86_64-unknown-linux-gnu -C opt-level=3 -C codegen-units=1 --emit=obj` (zero `asm!`, zero `include_bytes!`, zero `unsafe {}` blocks, zero byte transplantation).
- Data-window shard: `research/data-windows/agy-evmrpc-closure-data.json` (ready for `@integrator` wiring into `research/data-windows.json`).

## Verification
```bash
(cd research/work-items/RE-011-node115-agy-evmrpc-data-closure && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-011-node115-agy-evmrpc-data-closure/verify.py --self-test
python3 -B -m unittest tests/test_agy_evmrpc_data_closure_115.py -v
```
