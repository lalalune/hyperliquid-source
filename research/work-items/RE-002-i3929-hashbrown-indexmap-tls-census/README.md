# RE-002-i3929-hashbrown-indexmap-tls-census

- **Issue**: `#3929` (Node #115 acceptance audit: unmatched pure-vendor `.text` FDE coverage)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc +1.95.0 (59807616e 2026-04-14)` (`--release --offline --locked --target x86_64-unknown-linux-gnu`, `lto = "thin"`, `overflow-checks = true`, `RUSTFLAGS="-C save-temps"`)
- **Attribution**: Strictly `dependency = "vendored-crates"`, `component = "foundation"` (`0` first-party credit, `0` `drop_in_place` glue, `0` `core`/`alloc`/`std` sysroot credit, `0` gate flips).

## Summary

Independent `#![forbid(unsafe_code)]` Rust harness exercising unmodified crates.io `hashbrown 0.15.2`, `indexmap 2.7.1`, `foldhash 0.1.5`, `serde 1.0.229`, `serde_core 1.0.229`, `serde_json 1.0.154`, `rmp 0.8.14`, and `rmp-serde 1.3.0` across `HashMap`, `HashSet`, `IndexMap`, `IndexSet`, and `hashbrown::{HashMap, HashSet}` over standard and opaque natural-Visitor Copy/Drop key and value layouts.

- **New unmatched pure-vendor FDEs**: `24` complete `.eh_frame` `.text` FDEs (`node115-i3929-hi-*`)
- **Total bytes**: `5,341 B` (`5,007 B` raw-equal = `93.75%`, `10` Location-proven FDEs, `0` rejected first-party Location xrefs, `0` overlaps with live `byte-windows.json` and pending Batches 4–8)
- **Per-crate breakdown**:
  - `hashbrown 0.15.2`: `16` FDEs (`3,781 B`)
  - `serde_json 1.0.154`: `8` FDEs (`1,560 B`)

## Reproduction & Verification

```bash
CARGO_TARGET_DIR=work/i3929/target-hi RUSTFLAGS="-C save-temps" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-002-i3929-hashbrown-indexmap-tls-census/harness/Cargo.toml

(cd research/work-items/RE-002-i3929-hashbrown-indexmap-tls-census && sha256sum -c MANIFEST.sha256)

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests/test_audit_i3929_hashbrown_indexmap_tls_census_115.py
```
