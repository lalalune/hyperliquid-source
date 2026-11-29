# RE-002-node115-chrono-uint-wave18-census

Wave-18 concrete crates.io dependency census (`chrono 0.4.38`, `primitive-types 0.12.2`, `ruint 1.18.0`, `alloy-trie 0.9.5`, `nybbles 0.4.8`, `alloy-primitives 1.7.3`, `alloy-rlp 0.3.17`, `keccak-asm 0.1.6`, `clap 2.34.0`, `log4rs 1.3.0`) for Linux x86-64 `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

Strictly dependency-tagged ONLY (`vendored-crates:<crate>`, `component: "foundation"`, zero first-party credit, Wave-18 prefix `node115-cu-w18-`).

## Summary

- **Windows**: `56` complete `.eh_frame` `.text` FDEs (`0` overlaps, `0` relaxations)
- **Total bytes**: `29,000 B` (`+0.03464%` of `.text`)
- **Raw-equal bytes**: `27,170 / 29,000 B` (`93.69%`)
- **Unique templates**: `12` deduplicated into `bodies.bin` (`8,199 B`)
- **PIE `.data.rel.ro` `Location` ELF gate**: `40` FDEs / `26,773 B` direct `Location`-proven, `0` first-party path leakage
- **Toolchain & Profile**: `rustc 1.95.0 (59807616e 2026-04-14)`, workspace `.rlib` + `bin`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`, `--offline --locked`

## Breakdown by Crate

| Crate | Windows | Bytes |
|---|---:|---:|
| `rmp-serde` | 6 | 11,558 B |
| `chrono` | 5 | 8,955 B |
| `ruint` | 25 | 6,204 B |
| `log4rs` | 9 | 1,180 B |
| `nybbles` | 5 | 635 B |
| `clap` | 6 | 468 B |

## Verification

```bash
sha256sum -c MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_chrono_uint_wave18_census_115.py -v
```
