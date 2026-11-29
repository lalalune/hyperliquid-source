# RE-002 — Node #115 `serde_core 1.0.229` `Visitor::visit_*` Default-Method Census (`node115-serde-core-vis-*`)

Dual-relocation-authenticated, relocation-qualified byte census of unmodified crates.io `serde_core 1.0.229` `serde_core::de::Visitor::visit_*` default trait method monomorphizations compiled under the node #115 ThinLTO + `tikv-jemallocator` toolchain (`rustc 1.95.0 (59807616e 2026-04-14)`, `x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `serde = "=1.0.229"`, `serde_json = "=1.0.154"`, `rmp-serde = "=1.3.0"`).

## Scope & Attribution Policy

- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Attribution**: Strictly **dependency-tagged (`vendored-crates:serde_core`, `component: "foundation"`, zero first-party credit)**. Every admitted FDE matches one of 35 compiled unmodified `serde_core 1.0.229` (`MIT OR Apache-2.0`) `Visitor::visit_*` default trait method implementations (deduplicated into a `4.2 KB` `bodies.bin`), with zero harness symbols, zero `drop_in_place` glue, and zero stdlib attribution.
- **Disjointness**: 0 internal overlaps, 0 overlaps with live Wave-9 `research/byte-windows.json`, and 0 overlaps across all sibling peer packets (including `RE-002-node115-serde-monomorph-wave3-census`).

## Summary

| Metric | Value |
| --- | ---: |
| Admitted FDE windows | **18,911** |
| Total `.text` bytes | **2,168,242 B** (`2.58988%` of node #115 `.text`) |
| Unique compiled `serde_core` bodies | **35** (`bodies.bin` = `4.2 KB`) |
| Unique `dyn Expected` vtables proven | **3,072** |
| Authenticated `rmp_serde::decode::Error::custom` callees | **6** (`100%` of all PLT32 calls) |
| Raw-equal windows | `0` |
| Relaxed windows | `0` (`100%` strict relocation-qualified via `tools/byte_progress.py::compare`) |
| Dependency / crate | `vendored-crates:serde_core` (`1.0.229`, `MIT OR Apache-2.0`) |

### Method Breakdown (18 `serde_core::de::Visitor` Default Trait Methods)

| Method | Windows | Bytes |
| --- | ---: | ---: |
| `visit_newtype_struct` | 2,395 | 260,594 |
| `visit_u8` | 1,857 | 221,411 |
| `visit_map` | 1,659 | 176,692 |
| `visit_bytes` | 1,377 | 167,496 |
| `visit_str` | 1,354 | 164,917 |
| `visit_seq` | 1,349 | 141,766 |
| `visit_i8` | 996 | 117,537 |
| `visit_f32` | 908 | 108,050 |
| `visit_i16` | 903 | 106,572 |
| `visit_i32` | 903 | 105,669 |
| `visit_f64` | 908 | 104,418 |
| `visit_bool` | 907 | 103,400 |
| `visit_i64` | 903 | 102,960 |
| `visit_unit` | 896 | 97,710 |
| `visit_u16` | 529 | 63,407 |
| `visit_u32` | 529 | 62,878 |
| `visit_u64` | 529 | 61,820 |
| `visit_none` | 9 | 945 |
| **Total** | **18,911** | **2,168,242** |

## Airtight Dual-Relocation ELF Authentication

Every single one of the `18,911` admitted FDEs passes ALL gates enforced in `census.py --verify`:

1. Exact complete `.eh_frame` `.text` FDE (`length >= 32 B`, unmasked bytes `>= 16 B`, `rel_bytes * 2 <= length`, `0` relaxations, `100%` relocation-qualified via `tools/byte_progress.py::compare`).
2. **PC32 `dyn Expected` vtable proof**: a PC32 relocation inside the FDE resolves to a `.data.rel.ro` vtable whose `.rela.dyn` slot 3 (`vtable_va + 24`) resolves to `.text` `Expected::fmt`, which directly loads an authenticated ASCII expected string from `.rodata` (`3,072` unique vtables).
3. **PLT32 callee authentication**: EVERY PLT32 `call`/`jmp` relocation inside the FDE resolves strictly to one of the 6 `154 B` `<rmp_serde::decode::Error as serde_core::de::Error>::custom` FDEs (`0x14a9620`, `0x1741ff0`, `0x18be120`, `0x3046740`, `0x4761680`, `0x4892290`), each independently verified via `tools/byte_progress.py::compare` against unmodified crates.io `rmp-serde 1.3.0` (`MIT OR Apache-2.0`).

## Reproducibility & Verification

```bash
# Re-verify committed packet against artifacts/node/115/hl-node
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-serde-core-visitor-defaults-census/census.py --verify

# Verify packet SHA-256 manifest
(cd research/work-items/RE-002-node115-serde-core-visitor-defaults-census && sha256sum -c MANIFEST.sha256)

# Run unit tests & negative controls
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_serde_core_visitor_defaults_census_115 -v
```
