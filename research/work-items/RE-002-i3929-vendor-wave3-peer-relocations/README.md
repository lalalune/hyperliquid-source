# RE-002-i3929-vendor-wave3-peer-relocations

- **Issue**: `#3929` (Node #115 acceptance audit: vendored-crate relocation closure)
- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Algorithm**: Pinned `RE-002-node115-sysroot-peer-relocations/rebuild.py` (SHA-256 `6bd0b733e96cab7c61f00d928e45947ab4f77e208642e4620ed752bd432e291d`).
- **Attribution**: Strictly `dependency = "vendored-crates"`, `component = "foundation"` (`0` sysroot credit, `0` first-party credit, `0` new coverage extent, `0` overlaps, `0` gate flips).

## Summary

Independent peer-relocation reconstruction across five additional pre-swarm vendored-crate RE-002 censuses (`RE-002-node115-ser-encode-wave14-census`, `RE-002-node115-rmp-serde-opaque-containers-census`, `RE-002-node115-wave13-monomorph-census`, `RE-002-node115-thinlto-wave4-census`, `RE-002-node115-rust-tls-runtime-census`):

- **Upgraded windows**: `252` (`256` attempted, `4` unchanged honestly skipped)
- **Relocations placed**: `1,571` (`509` `R_X86_64_PC32`, `299` `R_X86_64_PLT32`, `763` `R_X86_64_GOTPCREL`); `236` rejected honestly retained masked and archived in `rejected.bin`
- **Raw-equal bytes**: `114,869 -> 120,958 / 124,236 B` (**`+6,089` raw-equal bytes**)
- **Newly 100% raw-equal complete FDEs**: `20` (`4,447 B`, `relocations: null`)
- **Per-census breakdown**:
  - `RE-002-node115-ser-encode-wave14-census`: `149` windows upgraded, `+3,986` raw-equal B, `15` newly raw-equal FDEs (`3,474 B`)
  - `RE-002-node115-rmp-serde-opaque-containers-census`: `64` windows upgraded, `+990` raw-equal B, `2` newly raw-equal FDEs (`464 B`)
  - `RE-002-node115-rust-tls-runtime-census`: `11` windows upgraded, `+481` raw-equal B, `0` newly raw-equal FDEs
  - `RE-002-node115-wave13-monomorph-census`: `15` windows upgraded, `+478` raw-equal B, `2` newly raw-equal FDEs (`188 B`)
  - `RE-002-node115-thinlto-wave4-census`: `13` windows upgraded, `+154` raw-equal B, `1` newly raw-equal FDE (`321 B`)

## Verification

```bash
(cd research/work-items/RE-002-i3929-vendor-wave3-peer-relocations && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_audit_i3929_vendor_wave3_peer_relocations_115.py
```
