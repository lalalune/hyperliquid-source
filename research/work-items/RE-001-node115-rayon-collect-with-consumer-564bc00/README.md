# RE-001-node115-rayon-collect-with-consumer-564bc00

Static binary witness and clean-room `rustc 1.95.0` reconstruction of node `#115` FDE `0x564bc00..0x564bdbe` (`446 B`, FDE `#108205`, CIE `0x103d604`, LSDA `0x3bac94`).

## Identity & Scope

- **Target:** `artifacts/node/115/hl-node` (`sha256: a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Extent:** `0x564bc00..0x564bdbe` (`446 B`, file offset `0x564ac00`, body `sha256: d06af8eb05ecf3f437c9213c996c1de29d91855890286da39755642bfe376716`)
- **Caller:** direct call at `0x5618914` inside `0x5618890..0x5618986` (FDE `#107534`)
- **Semantic Role:** `rayon::iter::collect::collect_with_consumer` (`rayon 1.10.0`, the version that `RE-002-i11387-crate-version-table` proves; `collect/mod.rs:100:5`, `collect/consumer.rs:18:9` / `18:17`) specialized for `sl.par_iter().zip_eq(items.into_par_iter()).enumerate().map(|(i, (s, it))| ...).collect::<Vec<Row90>>()`, calling `vec::IntoIter::<Item70>::with_producer` at `0x5b5c380..0x5b5c42b` (FDE `#119730`). Twin instantiation: `0x564b740`.
- **Zero External Crates / Safe Rust:** `0` external crates; `#![forbid(unsafe_code)]` on both `app` and `ext`.

## Verification Metrics

- **Extent:** `446 / 446 B` exact
- **Non-relocation equality:** `382 / 382 B` (`100.00%`), `relocation_qualified = true`, `non_relocation_difference_offsets = []`
- **Relocations:** `16 / 16` exact (`vec::IntoIter::with_producer`, `RawVecInner::reserve`, `panic_const_sub_overflow`, `panic` capacity assertion, `usize::fmt`, `panic_fmt` expected writes, `drop_in_place` closure x2, `CollectResult<Row90>::drop`, `_Unwind_Resume`, `panic_in_cleanup`)
- **`.rodata` constants:** `47 / 47 B` `"assertion failed: vec.capacity() - start >= len"` + `36 / 36 B` `expected {len} total writes, but got {actual_writes}` format template exact
- **LSDA (`.gcc_except_table`):** `44 / 44 B` active (`48 / 48 B` aligned) byte-identical
- **Negative controls:** `9 / 9` rejected (both live-binary and offline-witness modes)

## Registry

The registry has the function as `node115-vendored-rayon-collect-with-consumer-564bc00` (component foundation, tag vendored-crates). An earlier version of this file named rayon 1.12.0. That release has the assertion of `consumer.rs` on line 17, the node has it on line 18, as 1.10.0 does. The harness is a rewrite of the library code, not a build of the published crate.

## Commands

```bash
python3 research/work-items/RE-001-node115-rayon-collect-with-consumer-564bc00/verify.py --check --controls
python3 research/work-items/RE-001-node115-rayon-collect-with-consumer-564bc00/verify.py --rebuild --controls
python3 -m unittest tests/test_rayon_collect_with_consumer_564bc00_115.py
cargo test --offline --locked --manifest-path research/work-items/RE-001-node115-rayon-collect-with-consumer-564bc00/harness/Cargo.toml
(cd research/work-items/RE-001-node115-rayon-collect-with-consumer-564bc00 && sha256sum -c MANIFEST.sha256)
```
