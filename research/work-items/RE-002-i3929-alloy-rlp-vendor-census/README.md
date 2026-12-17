# RE-002-i3929-alloy-rlp-vendor-census

- **Issue**: `#3929` (Node #115 acceptance audit: unmatched pure-vendor `.text` FDE coverage)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Compiler**: `rustc +1.95.0 (59807616e 2026-04-14)` (`--release --offline --locked --target x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `RUSTFLAGS="-C save-temps"`, `tikv-jemallocator 0.6.0`)
- **Attribution**: Strictly `dependency = "vendored-crates"`, `component = "foundation"` (`0` first-party credit, `0` `drop_in_place` glue, `0` `core`/`alloc`/`std` sysroot credit, `0` gate flips).

## Summary

Independent `#![forbid(unsafe_code)]` Rust harness compiling unmodified permissively licensed crates.io sources (`alloy-consensus 2.1.1`, `alloy-eip7702 0.6.4`, `alloy-primitives 1.6.1` with `asm-keccak` / `keccak-asm 0.1.6`, `alloy-rlp 0.3.16`, `alloy-sol-types 1.6.1`, `alloy-trie 0.9.5`, `nybbles 0.4.8`, `ruint 1.21.1`) against complete unmatched `.eh_frame` `.text` FDEs of Linux x86-64 node #115.

- **New unmatched pure-vendor FDEs**: `32` complete `.eh_frame` `.text` FDEs (`node115-i8595-al-*`)
- **Total bytes**: `19,099 B` (`18,001 B` raw-equal [94.25%], `0` raw-equal FDEs, `0` TLS-relaxed FDEs, `25` Location-proven FDEs, `0` rejected first-party Location xrefs, `0` overlaps)
- **Per-crate breakdown**:
  - `alloy-primitives 1.6.1`: `12` FDEs (`6,257 B`) — `Signature::decode_rlp_vrs`, `Bytes as alloy_rlp::Decodable`, `utils::keccak256` (`keccak-asm 0.1.6`)
  - `alloy-consensus 2.1.1`: `11` FDEs (`5,365 B`) — `RlpEcdsaDecodableTx::rlp_decode_signed` and RLP transaction decode helpers
  - `ruint 1.21.1`: `7` FDEs (`4,866 B`) — `Uint as alloy_rlp::Decodable`
  - `alloy-eip7702 0.6.4`: `1` FDE (`2,457 B`) — `SignedAuthorization as alloy_rlp::Decodable`
  - `alloy-sol-types 1.6.1`: `1` FDE (`154 B`) — `SolType` data-type helper

## Reproduction & Verification

```bash
CARGO_TARGET_DIR=work/i8595/target-al-clean RUSTFLAGS="-C save-temps" \
  cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
  --manifest-path research/work-items/RE-002-i3929-alloy-rlp-vendor-census/harness/Cargo.toml

PYTHONDONTWRITEBYTECODE=1 python3 \
  research/work-items/RE-002-i3929-alloy-rlp-vendor-census/census.py --verify

(cd research/work-items/RE-002-i3929-alloy-rlp-vendor-census && sha256sum -c MANIFEST.sha256)

PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v \
  tests/test_audit_i8595_alloy_rlp_vendor_census_115.py
```
