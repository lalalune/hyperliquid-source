# RE-002-i3929-serde-vec-seq-deserializer-census

- **Issue**: `#3929` (Node #115 acceptance audit: unmatched pure-vendor `.text` FDE coverage)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc +1.95.0 (59807616e 2026-04-14)` (`--release --offline --locked --target x86_64-unknown-linux-gnu`, `lto = "thin"`, `overflow-checks = true`, `RUSTFLAGS="-C save-temps"`)
- **Attribution**: Strictly `dependency = "vendored-crates"`, `component = "foundation"` (`0` first-party credit, `0` `drop_in_place` glue, `0` `core`/`alloc`/`std` sysroot credit, `0` gate flips).

## Summary

Independent `#![forbid(unsafe_code)]` Rust harness exercising unmodified crates.io `rmp-serde 1.3.0`, `rmp 0.8.14`, `serde 1.0.229`, `serde_core 1.0.229`, and `serde_json 1.0.154` across natural unwinding `Visitor` element types (Copy, Drop, and Niche-bearing layouts from 1 to 256 bytes) inside `Vec<T>`, `VecDeque<T>`, `Box<[T]>`, `Option<T>`, `[T; 2]`, tuples, `BTreeMap`, `HashMap`, and untagged wrappers.

- **New unmatched pure-vendor FDEs**: `19` complete `.eh_frame` `.text` FDEs (`node115-i3929-vs-*`)
- **Total bytes**: `19,499 B` (`18,474 B` raw-equal = `94.74%`, `13` Location-proven FDEs, `0` rejected first-party Location xrefs, `0` overlaps with existing `byte-windows.json` and pending Batches 4–6)
- **Per-crate breakdown**:
  - `rmp-serde 1.3.0`: `6` FDEs (`16,257 B`) — `Deserializer::any_inner` (`3x 2,854 B` + `3x 2,565 B`)
  - `serde_core 1.0.229`: `13` FDEs (`3,242 B`) — `VecVisitor::visit_seq` (`2x 598 B`), `SeqDeserializer::next_element_seed` (`3x 124 B` + `2x 189 B`), `&mut rmp_serde::decode::Deserializer` (`6x 216 B`)

## Reproduction & Verification

```bash
CARGO_TARGET_DIR=work/i3929/proto-serde-seq/target RUSTFLAGS="-C save-temps" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-002-i3929-serde-vec-seq-deserializer-census/harness/Cargo.toml

(cd research/work-items/RE-002-i3929-serde-vec-seq-deserializer-census && sha256sum -c MANIFEST.sha256)

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests/test_audit_i3929_serde_vec_seq_deserializer_census_115.py
```
