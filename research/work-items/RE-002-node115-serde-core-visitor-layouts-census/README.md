# RE-002 — Node #115 `serde_core 1.0.229` `Visitor::visit_*` Layout-Variant Census (`node115-serde-core-vis2-*`)

Dual-relocation-authenticated, relocation-qualified byte census of unmodified crates.io `serde_core 1.0.229` `serde_core::de::Visitor::visit_*` default trait method monomorphizations across `Result<Self::Value, rmp_serde::decode::Error>` niche/discriminant/alignment return layouts, compiled under the exact node #115 ThinLTO + `tikv-jemallocator` toolchain (`rustc 1.95.0 (59807616e 2026-04-14)`, `x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `serde = "=1.0.229"`, `rmp-serde = "=1.3.0"`).

## Scope & Attribution Policy

- **Target**: `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Attribution**: Strictly **dependency-tagged (`vendored-crates:serde_core`, `component: "foundation"`, zero first-party credit)**. Every admitted FDE matches one of `733` compiled unmodified `serde_core 1.0.229` (`MIT OR Apache-2.0`) `Visitor::visit_*` default trait method implementations (deduplicated into an `88 KB` `bodies.bin`), with zero harness symbols, zero `drop_in_place` glue, and zero stdlib attribution.
- **Disjointness**: 0 internal overlaps, 0 overlaps with live Wave-10 `research/byte-windows.json` (`38,677` windows at `41db95e7e`), and 0 overlaps across all committed sibling peer packets (including Wave 10's `RE-002-node115-serde-core-visitor-defaults-census`).
- **Why this extends Wave 10**: Wave 10 (`node115-serde-core-vis-*`, `18,911w / 2,168,242 B`) covered `Result<Self::Value, rmp_serde::decode::Error>` returns whose `Err` slot sat at `sret` offset `+0` for simple enum/struct values. On x86-64 System V ABI, complex domain `Self::Value` types introduce `Vec`/`Option<Vec>` `RawVec::cap` niches (`0x8000_0000_0000_0000 + K`), multi-variant enum discriminant tags (`1..=135`), `NonNull`/`Box`/`NonZeroU32` zero niches, `bool` niches at non-zero struct offsets, `align(16)`/`align(32)` `sret` shifts (`add $8/$16/$24/$32, %rdi`), and unit/ZST `Error`-niche returns (no tag write). Sweeping these safe Rust return layouts in a `#![forbid(unsafe_code)]` dual-binary locked harness (`harness/src/main.rs` + `harness/src/err.rs`) recovers `9,273` additional `serde_core 1.0.229` FDEs (`+1,165,678 B`).
- **Other `serde::de::Error` types audited**: Empirically scanning node #115 `.text` for `serde_json::error::Error::custom` (`134 B`, 8 verified FDEs), `serde::de::value::Error`, `bincode::Error`, and `serde_urlencoded::de::Error` confirmed only 24 untaken FDEs (`3,685 B`) calling `serde_json::error::Error::custom`, because `serde_json` only invokes JSON-relevant `visit_*` methods and inlines its 8-byte `Box<ErrorImpl>` error construction.

## Summary

| Metric | Value |
| --- | ---: |
| Admitted FDE windows | **9,273** |
| Total `.text` bytes | **1,165,678 B** (`1.39235%` of node #115 `.text`) |
| Unique compiled `serde_core` bodies | **733** (`bodies.bin` = `88 KB`) |
| Unique `dyn Expected` vtables proven | **1,313** |
| Authenticated `rmp_serde::decode::Error::custom` callees | **4** (`100%` of all PLT32 calls) |
| Raw-equal windows | `0` |
| Relaxed windows | `0` (`100%` strict relocation-qualified via `tools/byte_progress.py::compare`) |
| Dependency / crate | `vendored-crates:serde_core` (`1.0.229`, `MIT OR Apache-2.0`) |

### Method Breakdown (18 `serde_core::de::Visitor` Default Trait Methods)

| Method | Windows | Bytes |
| --- | ---: | ---: |
| `visit_u8` | 1,158 | 148,621 |
| `visit_borrowed_str` | 1,129 | 145,809 |
| `visit_bytes` | 1,102 | 142,287 |
| `visit_newtype_struct` | 1,118 | 133,190 |
| `visit_map` | 436 | 51,938 |
| `visit_i8` | 400 | 51,293 |
| `visit_f32` | 386 | 49,869 |
| `visit_i16` | 386 | 49,483 |
| `visit_i32` | 386 | 49,097 |
| `visit_u16` | 386 | 49,097 |
| `visit_u32` | 386 | 48,711 |
| `visit_f64` | 386 | 48,325 |
| `visit_bool` | 386 | 47,939 |
| `visit_i64` | 386 | 47,939 |
| `visit_u64` | 386 | 47,939 |
| `visit_unit` | 386 | 46,009 |
| `visit_none` | 66 | 7,656 |
| `visit_seq` | 4 | 476 |
| **Total** | **9,273** | **1,165,678** |

## Airtight Dual-Relocation ELF Authentication

Every single one of the `9,273` admitted FDEs passes ALL gates enforced in `census.py --verify`:

1. Exact complete `.eh_frame` `.text` FDE (`length >= 32 B`, unmasked bytes `>= 16 B`, `rel_bytes * 2 <= length`, `0` relaxations, `100%` relocation-qualified via `tools/byte_progress.py::compare`).
2. **PC32 `dyn Expected` vtable proof**: a PC32 relocation inside the FDE resolves to a `.data.rel.ro` vtable whose `.rela.dyn` slot 3 (`vtable_va + 24`) resolves to `.text` `Expected::fmt`, which directly loads an authenticated ASCII expected string from `.rodata` (`1,313` unique vtables).
3. **PLT32 callee authentication**: EVERY PLT32 `call`/`jmp` relocation inside the FDE resolves strictly to one of the 4 `154 B` `<rmp_serde::decode::Error as serde_core::de::Error>::custom` FDEs (`0x14a9620`, `0x18be120`, `0x3046740`, `0x4892290`), each independently verified via `tools/byte_progress.py::compare` against our locked offline build of unmodified crates.io `rmp-serde 1.3.0` (`MIT OR Apache-2.0`).

## Reproducibility & Verification

```bash
# Verify packet SHA-256 manifest
(cd research/work-items/RE-002-node115-serde-core-visitor-layouts-census && sha256sum -c MANIFEST.sha256)

# Re-verify committed packet and offline locked rebuild against artifacts/node/115/hl-node
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-serde-core-visitor-layouts-census/census.py --verify --rebuild

# Run unit tests & negative controls
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_serde_core_visitor_layouts_census_115 -v
```
