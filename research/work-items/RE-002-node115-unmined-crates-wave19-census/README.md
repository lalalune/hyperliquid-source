# RE-002-node115-unmined-crates-wave19-census

Wave-19 unmined concrete crates.io dependency census (`rust_decimal 1.36.0`, `jsonrpsee 0.24.7`, `axum 0.6.20`, `bitvec 1.0.1`, `sysinfo 0.29.11`, `rand 0.8.5`, `alloy-sol-types 1.7.3`, `alloy-consensus 2.1.1`, `alloy-eips 2.1.1`, `curve25519-dalek-ng 4.1.1`, `lz4_flex 0.11.6`, `flate2 1.1.0`, `regex 1.11.1`, `idna 1.0.3`, and locked transitives) for Linux x86-64 `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

Strictly dependency-tagged ONLY (`vendored-crates:<crate>`, `component: "foundation"`, zero first-party credit, Wave-19 prefix `node115-unmined-w19-`).

## Summary

- **Windows**: `31` complete `.eh_frame` `.text` FDEs (`0` overlaps, `0` relaxations)
- **Total bytes**: `12,000 B` (`+0.01433%` of `.text`)
- **Raw-equal bytes**: `11,378 / 12,000 B` (`94.82%`)
- **Unique templates**: `12` deduplicated into `bodies.bin` (`7,810 B`)
- **PIE `.data.rel.ro` `Location` ELF gate**: `2` FDEs / `5,905 B` direct `Location`-proven, `0` first-party path leakage
- **Toolchain & Profile**: `rustc 1.95.0 (59807616e 2026-04-14)`, workspace `.rlib` + `bin`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`, `--offline --locked`

## Breakdown by Crate

| Crate | Windows | Bytes |
|---|---:|---:|
| `hashbrown` | 12 | 6,323 B |
| `idna` | 1 | 3,795 B |
| `rust_decimal` | 8 | 605 B |
| `axum` | 2 | 500 B |
| `once_cell` | 7 | 497 B |
| `matchit` | 1 | 280 B |

## Verification

```bash
sha256sum -c MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_unmined_crates_wave19_census_115.py -v
```
