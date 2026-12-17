# RE-002 (#3929): Pure-Vendor Dependency `.text` Coverage Wave 3 (`rayon-core 1.12.1` / `rayon 1.10.0`) on Node #115

- **Target:** `artifacts/node/115/hl-node` (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Attribution:** `dependency: "vendored-crates"`, `component: "foundation"`, `source_kind: "published-crate rebuild"` (**zero** first-party credit, **zero** `drop_in_place`, **zero** `core`/`alloc`/`std` sysroot credit, **zero** first-party `core::panic::Location` xrefs).
- **Toolchain & Profile:** `rustc 1.95.0 (59807616e 2026-04-14)`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = 0.6.0`, `--offline --locked` (12 permissive MIT/Apache-2.0 registry crates, `cc = 1.12.0`, `find-msvc-tools = 0.1.16`, zero `signal-hook-registry`, `#![forbid(unsafe_code)]`).
- **Two Deterministic ThinLTO Lanes:**
  - `lane_a_lib_cgu1`: 2-crate `hl_i3929_dw3_lib` (`codegen-units = 1`) + `hl_i3929_dw3_bin_a` (`tikv-jemallocator`)
  - `lane_b_bin_cgu16`: single-crate `hl_i3929_dw3_bin_b` (default ThinLTO CGUs)

## Verified Coverage Delta

- **Windows:** `41` brand-new, strictly disjoint complete `.eh_frame` `.text` FDEs (`21,342 B` total)
- **Raw-equal bytes:** `18,777 / 21,342 B` (`87.98%`), `0` 100.00% raw-equal FDEs, `0` non-relocation diffs
- **TLS / Location accounting:** `26` TLS-relaxed (`gottpoff-ie-le`), `27` `TPOFF32`, `39` Location-proven, `0` first-party Location rejections

### By Crate
- `rayon`: `1` FDEs / `237 B`
- `rayon-core`: `40` FDEs / `21,105 B`

### By Lane
- `lane_a_lib_cgu1`: `31` FDEs / `15,431 B`
- `lane_b_bin_cgu16`: `10` FDEs / `5,911 B`

## Verification

```bash
python3 -O -B research/work-items/RE-002-i3929-dep-coverage-wave3/census.py --verify --rebuild
python3 -O -B -m unittest tests.test_audit_i3929_dep_coverage_wave3_115
python3 tools/verify_packets.py
```
