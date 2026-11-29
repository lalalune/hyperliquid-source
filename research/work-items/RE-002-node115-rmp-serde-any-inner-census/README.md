# RE-002: Node #115 `rmp-serde 1.3.0` + `rmp 0.8.14` `Deserializer::any_inner` Census

## Summary
- **Target**: Linux x86-64 node #115 (`artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Attribution**: Strictly dependency-tagged ONLY (`dependency: "vendored-crates:rmp-serde"`, `component: "foundation"`, zero first-party credit; unmodified crates.io `rmp = "=0.8.14"` `MIT` + `rmp-serde = "=1.3.0"` `MIT`)
- **Window prefix**: `node115-rmp-anyinner-`
- **Matched windows**: **711** complete `.eh_frame` `.text` FDEs = **+1,415,603 B** (**+1.69088%** of `.text`, **1,315,889 / 1,415,603 B = 92.96%** raw-equal, 0 relaxations, 0 overlaps):
  - `rmp_serde::decode::Deserializer<ReadRefReader<[u8]>, StructMapConfig>::any_inner<V>`: **710** FDEs / **1,414,906 B** (`2,073 B` x 462, `1,769 B` x 175, `2,008 B` x 28, `1,969 B` x 22, `2,310 B` x 10, `1,860 B` x 4, `1,553 B` x 3, `2,378 B` x 3, `1,910 B` x 3)
  - `rmp_serde::decode::any_num<ReadRefReader<[u8]>, V>`: **1** FDE / **697 B**
- **Compact storage**: `bodies.bin` = **20,535 B** across **11** deduplicated compiled templates (`SHA-256 76b5d03cc37442c2aab24badc27e0ead36e34b8a854f863969476cf0644c638a`).

## Key Provenance & ABI Findings
1. **Exact `rmp = "=0.8.14"` (`MIT`) version**: Node #115's `any_inner` matches `FixNeg` (`0xe0..=0xff`) immediately after `FixPos` (`0x00..=0x7f`) with a **225-entry** (`0x00..=0xe0`) `.rodata` relative jump table — matching unmodified crates.io `rmp 0.8.14` (changed in `0.8.15`).
2. **Exact workspace `.rlib` + `bin` ThinLTO ABI**: Defining `Visitor` structs inside functions (`serde_derive` layout) without `#[inline(never)]` gives `visit_seq`/`visit_map` `LOCAL` ELF linkage (`e8 PLT32`, 5 B) while `rmp_serde::decode::any_num` retains `GLOBAL` linkage (`ff 15 GOTPCREL`, 6 B) — reproducing node #115's exact `2,073 B`, `1,769 B`, `2,008 B`, `1,969 B`, and `2,310 B` FDE layouts bit-for-bit after relocation masking.

## Triple ELF Authentication Gates
Every admitted FDE passes ALL gates:
1. Unmodified crates.io `rmp 0.8.14` (`MIT`) + `rmp-serde 1.3.0` (`MIT`) + `serde 1.0.229` (`MIT OR Apache-2.0`) + `tikv-jemallocator 0.6.0` (`MIT/Apache-2.0`), `#![forbid(unsafe_code)]`, `--offline --locked`, defining symbol strictly `rmp_serde::decode::Deserializer::any_inner` or `rmp_serde::decode::any_num` (0 `drop_in_place` / harness symbols).
2. Complete `.eh_frame` `.text` FDE, `len >= 200` (`>= 1000` for `any_inner`), `unmasked >= 150`, `masked * 2 <= len`, 100% strict `tools/byte_progress.py::compare` (`0` relaxations).
3. For every `any_inner` FDE (`710/710`):
   - Valid 225-entry `.rodata` jump table landing strictly inside `[start, end)` (`>= 12` distinct arms).
   - `>= 5` (gate `>= 3`) `.data.rel.ro` `core::panic::Location` structs naming `/home/ubuntu/hl/code_Mainnet/z_vendor/rmp-serde/src/decode.rs` at exact lines `{569, 574, 588, 593, 621}` (`0` non-`rmp-serde` first-party `Location` leakage).
   - `.rela.dyn` `GOTPCREL` target resolves to a valid `.text` `any_num` FDE (`526/710` directly in Wave 11's verified `any_num` pool).
4. Zero overlap internally, against live `research/byte-windows.json`, and across all committed sibling packets under `research/work-items/`.

## Reproduce & Verify
```bash
sha256sum -c research/work-items/RE-002-node115-rmp-serde-any-inner-census/MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-any-inner-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rmp-serde-any-inner-census/census.py --verify --rebuild
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_rmp_serde_any_inner_census_115 -v
```
