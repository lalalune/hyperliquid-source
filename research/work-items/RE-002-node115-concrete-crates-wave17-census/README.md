# RE-002-node115-concrete-crates-wave17-census

Wave-17 concrete crates.io dependency census (`tokio 1.53.1`, `h2 0.3.26`, `hyper 0.14.29`, `http 0.2.12`, `bytes 1.11.1`, `futures-util 0.3.31`, `rayon 1.10.0`, `rayon-core 1.12.1`, `crossbeam-deque 0.8.5`, `chrono 0.4.38`, `primitive-types 0.12.2`) for Linux x86-64 `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

Strictly dependency-tagged ONLY (`vendored-crates:<crate>`, `component: "foundation"`, zero first-party credit, Wave-17 prefix `node115-conc-w17-`).

## Summary

- **Windows**: `295` complete `.eh_frame` `.text` FDEs (`0` overlaps, `0` relaxations)
- **Total bytes**: `111,547 B` (`+0.13324%` of `.text`)
- **Raw-equal bytes**: `101,110 / 111,547 B` (`90.64%`)
- **Unique templates**: `56` deduplicated into `bodies.bin` (`23,618 B`)
- **PIE `.data.rel.ro` `Location` ELF gate**: `128` FDEs / `60,006 B` direct `Location`-proven, `0` first-party path leakage
- **Toolchain & Profile**: `rustc 1.95.0 (59807616e 2026-04-14)`, workspace `.rlib` + `bin`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`, `--offline --locked`

## Breakdown by Crate

| Crate | Windows | Bytes |
|---|---:|---:|
| `http` | 68 | 30,462 B |
| `rayon-core` | 44 | 19,349 B |
| `tokio` | 60 | 18,419 B |
| `h2` | 55 | 13,989 B |
| `rmp-serde` | 6 | 10,041 B |
| `hyper` | 9 | 4,722 B |
| `serde_json` | 6 | 3,312 B |
| `futures-channel` | 10 | 3,047 B |
| `bytes` | 5 | 2,505 B |
| `primitive-types` | 17 | 1,974 B |
| `crossbeam-deque` | 7 | 1,947 B |
| `futures-util` | 8 | 1,780 B |

## Verification

```bash
sha256sum -c MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_concrete_crates_wave17_census_115.py -v
```
