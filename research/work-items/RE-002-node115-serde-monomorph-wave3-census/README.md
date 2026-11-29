# RE-002 — Node #115 `serde 1.0.229` & `serde_json 1.0.154` Monomorphization Wave 3 Census (`node115-serde-mono3-*`)

Relocation-qualified byte census of unmodified crates.io `serde 1.0.229` (`ContentDeserializer<E>::deserialize_*`, `EnumDeserializer<E>::variant_seed`, `VariantDeserializer<E>::*`) and `serde_json 1.0.154` (`VariantAccess<R>::variant_seed`, `UnitVariantAccess<R>::variant_seed`, `VariantAccess<R>::*`) monomorphizations compiled under the node #115 ThinLTO + `tikv-jemallocator` toolchain (`rustc 1.95.0 (59807616e 2026-04-14)`, `x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `serde = "=1.0.229"`, `serde_json = "=1.0.154"`, `rmp-serde = "=1.3.0"`).

## Scope & Attribution Policy

- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Attribution**: Strictly **dependency-tagged (`vendored-crates:serde` & `vendored-crates:serde_json`, zero first-party credit)**. Every admitted symbol is strictly unmodified crates.io `serde 1.0.229` or `serde_json 1.0.154` (`MIT OR Apache-2.0`, recorded in `licenses.json`), excluding all harness tokens, `drop_in_place` glue, and stdlib symbols.
- **Disjointness**: 0 internal overlaps, 0 overlaps with live Wave-9 `research/byte-windows.json`, and 0 overlaps across all sibling peer packets.

## Summary

| Metric | Value |
| --- | ---: |
| Admitted FDE windows | **313** |
| Total `.text` bytes | **213,297 B** (`0.2548%` of node #115 `.text`) |
| `vendored-crates:serde` (`1.0.229`) | `221` windows / `182,127 B` |
| `vendored-crates:serde_json` (`1.0.154`) | `92` windows / `31,170 B` |
| Raw-equal windows | `0` |
| Relaxed windows | `0` (`100%` strict relocation-qualified via `tools/byte_progress.py::compare`) |

### Machine-Verifiable ELF Provenance Breakdown (313/313 Proven, 0 Unanchored)

| Proof Kind | Windows | Bytes | Mechanism |
| --- | ---: | ---: | --- |
| `direct_expected_vtable` | 142 | 70,970 | Direct PC32 -> `.data.rel.ro` `dyn Expected` vtable -> `.rela.dyn` slot 3 `Expected::fmt` -> `.rodata` |
| `callee_vtable` | 114 | 110,994 | Direct PLT32 call -> callee `.text` FDE -> `dyn Expected` vtable -> `Expected::fmt` -> `.rodata` |
| `callee_slice_table` | 51 | 28,719 | Direct PLT32 call -> callee `.text` FDE -> `.rela.dyn -> .data.rel.ro -> .rodata &[&str]` slice table |
| `direct_slice_table` | 6 | 2,614 | Direct PC32 -> `.rela.dyn -> .data.rel.ro -> .rodata &[&str]` slice table |
| **Total** | **313** | **213,297** | **100% ELF-proven** |

## Reproducibility & Verification

```bash
# Re-verify committed packet against artifacts/node/115/hl-node
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-serde-monomorph-wave3-census/census.py --verify

# Verify packet SHA-256 manifest
(cd research/work-items/RE-002-node115-serde-monomorph-wave3-census && sha256sum -c MANIFEST.sha256)

# Run unit tests & negative controls
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_serde_monomorph_wave3_census_115 -v
```
