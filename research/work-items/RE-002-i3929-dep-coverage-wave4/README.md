# RE-002 (#3929): Pure-Vendor Dependency `.text` Coverage Wave 4 (`revm 41.0.0` + `hashbrown`) on Node #115

- **Target:** `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Attribution:** `dependency: "vendored-crates"`, `component: "foundation"`, `source_kind: "published-crate rebuild"` (**zero** first-party credit, **zero** `drop_in_place`, **zero** `core`/`alloc`/`std` sysroot credit, **zero** first-party `core::panic::Location` xrefs).
- **Toolchain & Profile:** `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = 0.6.0`, `--offline --locked` (permissive Linux x86-64 licenses in `licenses.json`, `cc = 1.12.0`, `find-msvc-tools = 0.1.16`, zero `signal-hook-registry`, `#![forbid(unsafe_code)]`).

## Verified Coverage Delta

- **Windows:** `42` brand-new, strictly disjoint complete `.eh_frame` `.text` FDEs (`15,039 B` total)
- **Raw-equal bytes:** `14,380 / 15,039 B` (`95.62%`), `7` 100.00% raw-equal FDEs, `0` non-relocation diffs
- **TLS / Location accounting:** `0` TLS-relaxed, `4` `TPOFF32`, `8` Location-proven, `0` first-party Location rejections

### By Crate
- `hashbrown`: `10` FDEs / `1,758 B`
- `revm-context`: `2` FDEs / `2,348 B`
- `revm-context-interface`: `3` FDEs / `1,495 B`
- `revm-database`: `2` FDEs / `1,023 B`
- `revm-handler`: `1` FDEs / `1,182 B`
- `revm-interpreter`: `20` FDEs / `5,116 B`
- `revm-precompile`: `1` FDEs / `351 B`
- `revm-state`: `3` FDEs / `1,766 B`

### By Lane
- `lane_a_lib_cgu1`: `36` FDEs / `13,965 B`
- `lane_b_bin_cgu16`: `6` FDEs / `1,074 B`

## Verification

```bash
python3 -O -B research/work-items/RE-002-i3929-dep-coverage-wave4/census.py --verify --rebuild
python3 -O -B -m unittest tests.test_audit_i3929_dep_coverage_wave4_115
python3 tools/verify_packets.py
```
