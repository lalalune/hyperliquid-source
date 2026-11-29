# RE-002-node115-wave13-monomorph-census

Wave-13 non-overlapping dependency & `rustc 1.95.0` sysroot monomorphization census for Linux x86-64 `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

Strictly dependency-tagged (`component: "foundation"`, zero first-party credit, Wave-13 prefix `node115-w13-mono-`, strictly disjoint from both Wave-12 `research/byte-windows.json` and sibling Wave-13 `rmp-serde`/`serde_json` packet).

## Summary

- **Windows**: `187` complete `.eh_frame` `.text` FDEs (`0` overlaps, `0` relaxations)
- **Total bytes**: `50,249 B` (`+0.06002%` of `.text`)
- **Raw-equal bytes**: `46,601 / 50,249 B` (`92.74%`)
- **Unique templates**: `31` deduplicated into `bodies.bin` (`12,449 B`)
- **PIE `.data.rel.ro` `Location` ELF gate**: `107` FDEs / `28,507 B` direct `Location`-proven, `0` first-party path leakage
- **Toolchain & Profile**: `rustc 1.95.0 (59807616e 2026-04-14)`, workspace `.rlib` + `bin`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`, `--offline --locked`

## Breakdown by Dependency

| Dependency | Windows | Bytes |
|---|---:|---:|
| `rust-alloc` | 19 | 2,771 B |
| `rust-core` | 51 | 21,199 B |
| `rust-std` | 70 | 5,240 B |
| `vendored-crates` | 47 | 21,039 B |

## Breakdown by Family

| Family | Windows | Bytes |
|---|---:|---:|
| `alloc_btree` | 2 | 866 B |
| `alloc_vec` | 17 | 1,905 B |
| `core_fmt` | 6 | 576 B |
| `core_hash` | 21 | 9,236 B |
| `core_sort` | 13 | 8,736 B |
| `core_str` | 11 | 2,651 B |
| `hashbrown` | 5 | 780 B |
| `indexmap` | 22 | 17,557 B |
| `serde_core` | 20 | 2,702 B |
| `std_once` | 57 | 4,161 B |
| `std_tls` | 13 | 1,079 B |

## Verification

```bash
sha256sum -c MANIFEST.sha256
PYTHONDONTWRITEBYTECODE=1 python3 census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests/test_wave13_monomorph_census_115.py -v
```
