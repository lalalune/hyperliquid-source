# RE-002-i3929-idna-icu-smallvec-impl-serde-census

- **Issue**: `#3929` (Node #115 acceptance audit: unmatched pure-vendor `.text` FDE coverage)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc +1.95.0 (59807616e 2026-04-14)` (`--release --offline --locked --target x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `RUSTFLAGS="-C save-temps"`, `tikv-jemallocator 0.6.0`)
- **Attribution**: Strictly `dependency = "vendored-crates"`, `component = "foundation"` (`0` first-party credit, `0` `drop_in_place` glue, `0` `core`/`alloc`/`std` sysroot credit, `0` gate flips).

## Summary

Independent `#![forbid(unsafe_code)]` Rust harness compiling unmodified permissively licensed crates.io sources (`idna 1.0.3`, `icu_normalizer 1.5.0`, `smallvec 1.13.2`, `impl-serde 0.4.0`) against complete unmatched `.eh_frame` `.text` FDEs of Linux x86-64 node #115.

- **New unmatched pure-vendor FDEs**: `26` complete `.eh_frame` `.text` FDEs (`node115-i8595-is-*`)
- **Total bytes**: `19,164 B` (`17,819 B` raw-equal [92.98%], `0` raw-equal FDEs, `0` TLS-relaxed FDEs, `26` Location-proven FDEs, `0` rejected first-party Location xrefs, `0` overlaps)
- **Per-crate breakdown**:
  - `smallvec 1.13.2`: `12` FDEs (`7,971 B`)
  - `icu_normalizer 1.5.0`: `7` FDEs (`6,741 B`)
  - `idna 1.0.3`: `2` FDEs (`2,802 B`)
  - `impl-serde 0.4.0`: `5` FDEs (`1,650 B`)

## Reproduction & Verification

```bash
CARGO_TARGET_DIR=work/i8595/target-is-clean RUSTFLAGS="-C save-temps" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-002-i3929-idna-icu-smallvec-impl-serde-census/harness/Cargo.toml

PYTHONDONTWRITEBYTECODE=1 python3 \
  research/work-items/RE-002-i3929-idna-icu-smallvec-impl-serde-census/census.py --verify

(cd research/work-items/RE-002-i3929-idna-icu-smallvec-impl-serde-census && sha256sum -c MANIFEST.sha256)

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests/test_audit_i8595_idna_icu_smallvec_impl_serde_census_115.py
```

Raw verification output is recorded in [offline.log](offline.log).
