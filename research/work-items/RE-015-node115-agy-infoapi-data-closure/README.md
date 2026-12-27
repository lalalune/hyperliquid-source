# RE-015 #3921 node #115: closing all 225 remaining uncovered data references read by `info-api`

- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`), SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static parsing only; never executed.
- **Component**: `info-api`.
- **Scope**: Registers **229 compiled `rustc 1.95.0` data objects (`10,101 B`, `344` `.rela.dyn` `R_X86_64_RELATIVE` slots audited, `0` overlaps)** from clean-room `#![forbid(unsafe_code)]` Rust source (`src.rs`), covering all **225/225** remaining uncovered data references across the 725 registered `info-api` windows (after dropping `0x453040` and `0x6452f98`, which landed upstream on `d96a7a8fc0`) plus all **7** additional uncovered `Location` filename strings in `.rodata`, bringing `info-api` data-reference coverage to **760 / 760 (100.00%)** with **0** unregistered vtable `.text` slots.

## Contents
- **75 `.rodata` objects (`4,357 B`)**:
  - `59` string literals (`52` direct + `7` `Location` filename strings)
  - `1` Rust 1.95.0 `format_args!` template (`0x445eaa`, 39 B: `"time={} before post_only_until_time={}"`, emitted directly by `rustc 1.95.0`)
  - `6` numeric/constant tables: `[0.0f64, 1e6f64]` (`0x451ce0`), `1e15f64` (`0x459128`), `(8389u32, 2672u32, 0.32f64)` (`0x459898`), 256-entry `const fn` iterative `10.0^i` table (`0x5f1880`, 2,048 B), 3-tier margin table (`0x644428`, 48 B), and 20-byte EVM address (`0x7c93a9`, covering both `0x7c93a9` and `0x7c93b9`)
  - `9` `.rodata` switch jump tables (`1,388 B`, every 4-byte block-offset entry verified against the referencing function's CFG)
- **152 `.data.rel.ro` objects (`5,080 B`, `342` `R_X86_64_RELATIVE` slots)**:
  - `116` Rust trait-object vtables (all `.text` slots verified already registered in `research/byte-windows.json`)
  - `30` `core::panic::Location` structs (24 B each)
  - `5` `bytes::Bytes` vtables (`0x6403fc0`, `0x6404008`, `0x64040c0`, `0x64040e8`, `0x64615e0`, 40 B each; all 25 `.text` slots verified already registered)
  - `1` 55-entry `InfoRequest` variant-name pointer table (`0x6460d58..0x6460f10`, 440 B; all 55 `.rodata` string targets already covered)
- **2 `.data` objects (`664 B`, `2` `R_X86_64_RELATIVE` slots)**:
  - `0x64f3a18` (`632 B`): `std::sync::LazyLock<[u8; 624], fn() -> [u8; 624]>` (`RateLimiter`, init `0x2f19520`)
  - `0x64fda20` (`32 B`): `std::sync::LazyLock<[u8; 20], fn() -> [u8; 20]>` (init `0x4230ba0`, covers `0x64fda20`, `0x64fda30`, `0x64fda38`)
- Registered **223** data windows (`9,461 B`, `264` reloc slots, using `{"path", "pointer"}` relocation references) in `research/data-windows/agy-infoapi-closure-data.json`; the **6** all-pointer `.data.rel.ro` tables (`0x6403fc0`, `0x6404008`, `0x64040c0`, `0x64040e8`, `0x64615e0`, `0x6460d58`; `640 B`, `80` `.rela.dyn` slots, zero non-relocation bytes) remain compiled & audited in `records.json` + `verify.py` per `RE-009-node115-agy-storage-data-wave4` / `tools/byte_progress.py`.

## Verification
```bash
(cd research/work-items/RE-015-node115-agy-infoapi-data-closure && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-015-node115-agy-infoapi-data-closure/verify.py --rebuild --self-test
python3 -B -m unittest tests/test_agy_infoapi_data_closure_115.py -v
```
