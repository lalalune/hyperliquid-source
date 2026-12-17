# RE-002-i3929-revm-alloy-ruint-tls-census

- **Issue**: `#3929` (Node #115 acceptance audit: unmatched pure-vendor `.text` FDE coverage)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc +1.95.0 (59807616e 2026-04-14)` (`--release --offline --locked --target x86_64-unknown-linux-gnu`, `lto = "thin"`, `overflow-checks = true`, `RUSTFLAGS="-C save-temps"`)
- **Attribution**: Strictly `dependency = "vendored-crates"`, `component = "foundation"` (`0` first-party credit, `0` `drop_in_place` glue, `0` `core`/`alloc`/`std` sysroot credit, `0` gate flips).

## Summary

Independent `#![forbid(unsafe_code)]` Rust harness exercising unmodified crates.io `revm 41.0.0`, `alloy-trie 0.9.5`, `alloy-consensus 1.7.3`, `alloy-rlp 0.3.17`, `alloy-primitives 1.5.2`, `ruint 1.18.0`, `keccak-asm 0.1.6`, `nybbles 0.4.8`, and `serde_json 1.0.154` across custom `Database`/`DatabaseRef` (`Infallible` and `ErasedError`) and `Inspector` implementations.

- **New unmatched pure-vendor FDEs**: `42` complete `.eh_frame` `.text` FDEs (`node115-i3929-ra-*`)
- **Total bytes**: `3,208 B` (`2,763 B` raw-equal = `86.13%`, **`12` newly 100% raw-equal complete FDEs**, `0` rejected first-party Location xrefs, `0` overlaps with live `byte-windows.json` and pending Batches 4–9)
- **Per-crate breakdown**:
  - `serde_core 1.0.229`: `24` FDEs (`1,683 B`)
  - `revm-interpreter 41.0.0`: `16` FDEs (`1,423 B`)
  - `revm-bytecode 41.0.0`: `2` FDEs (`102 B`)

## Reproduction & Verification

```bash
CARGO_TARGET_DIR=work/i3929/target-ra RUSTFLAGS="-C save-temps" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-002-i3929-revm-alloy-ruint-tls-census/harness/Cargo.toml

(cd research/work-items/RE-002-i3929-revm-alloy-ruint-tls-census && sha256sum -c MANIFEST.sha256)

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests/test_audit_i3929_revm_alloy_ruint_tls_census_115.py
```
