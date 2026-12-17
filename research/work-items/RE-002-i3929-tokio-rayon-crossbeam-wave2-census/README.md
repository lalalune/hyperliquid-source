# RE-002-i3929-tokio-rayon-crossbeam-wave2-census

- **Issue**: `#3929` (Node #115 acceptance audit: unmatched pure-vendor `.text` FDE coverage)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc +1.95.0 (59807616e 2026-04-14)` (`--release --offline --locked --target x86_64-unknown-linux-gnu`, `lto = "thin"`, `overflow-checks = true`, `RUSTFLAGS="-C save-temps"`)
- **Attribution**: Strictly `dependency = "vendored-crates"`, `component = "foundation"` (`0` first-party credit, `0` `drop_in_place` glue, `0` `core`/`alloc`/`std` sysroot credit, `0` gate flips).

## Summary

Wave-2 independent `#![forbid(unsafe_code)]` Rust harness exercising unmodified crates.io `rayon-core 1.12.1`, `rayon 1.10.0`, `tokio 1.53.1`, and `crossbeam-deque 0.8.5` with x86-64 psABI TLS relaxations (`R_X86_64_TLSGD`, `R_X86_64_GOTTPOFF`, `R_X86_64_TPOFF32`) enabled across `rayon::join`, `rayon_core::join_context`, `rayon::scope`, `rayon::spawn`, `ParallelIterator` pipelines, `tokio` multi-thread/current-thread/LocalSet/`spawn_blocking`, and channels.

- **New unmatched pure-vendor FDEs**: `58` complete `.eh_frame` `.text` FDEs (`node115-i3929-tr2-*`)
- **Total bytes**: `32,866 B` (`29,405 B` raw-equal = `89.47%`, `33` TLS-relaxed FDEs, `51` Location-proven FDEs, `0` rejected first-party Location xrefs, `0` overlaps with live `byte-windows.json` and pending Batches 4–7)
- **Per-crate breakdown**:
  - `rayon-core 1.12.1`: `57` FDEs (`32,338 B`)
  - `tokio 1.53.1`: `1` FDE (`528 B`)

## Reproduction & Verification

```bash
CARGO_TARGET_DIR=work/i3929/proto-tk-lean/target RUSTFLAGS="-C save-temps" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-002-i3929-tokio-rayon-crossbeam-wave2-census/harness/Cargo.toml

(cd research/work-items/RE-002-i3929-tokio-rayon-crossbeam-wave2-census && sha256sum -c MANIFEST.sha256)

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests/test_audit_i3929_tokio_rayon_crossbeam_wave2_census_115.py
```
