# RE-002: Node #115 Rust Stdlib & Vendored Crate Layout-Grid X-Ray Census (Wave 8)

## Scope & Target
- **Target artifact**: `artifacts/node/115/hl-node` (Linux x86-64 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `#[global_allocator] = tikv_jemallocator::Jemalloc`.
- **Attribution**: Strictly dependency-tagged ONLY (`rust-core`, `rust-alloc`, `vendored-crates`; `component: "foundation"`, `native: false`). **Zero** first-party component credit and **zero** edits to `research/byte-windows.json`, `research/progress.json`, `src/`, or generated files.
- **Wave window prefix**: `node115-rust-vendor-w8-*`.

## X-Ray Layout-Grid Methodology
Analyzing Wave 7's highest-yield clusters (`RE-002-node115-rust-vendor-wave7-census`), we observed that:
1. `BTreeMap<K, V>::from_iter` internally invokes `alloc::collections::btree::map::BTreeMap::from_iter`'s own stdlib sort closure over `Vec<(K, V)>` (with zero user/harness symbols), instantiating `core::slice::sort::shared::smallsort::small_sort_general_with_scratch` (up to `3,227 B` per FDE) and `alloc::collections::btree::{node,append,fix}` (up to `3,266 B` per FDE) purely by `(K_layout, V_layout, needs_drop)`.
2. Prior waves primarily tested 8-byte-aligned Copy values (`[u64; N]`), leaving 1-byte (`[u8; 2..64]`), 2-byte (`[u16; 1..12]`), 4-byte (`[u32; 3..24]`), 16-byte (`[u128; 2..4]`), large 8-byte (`[u64; 17..48]`), and `needs_drop` (`Box<u64>`, `(String, [u64; 1..16])`, `(u128, String)`) layouts uncovered across `BTreeMap`, `VecDeque`, `core::slice::sort`, and `indexmap 2.7.1` (`foldhash 0.1.5`).

Across 5 locked ThinLTO+jemalloc harnesses (`w8b_btree_layout_copy`, `w8e_btree_from_iter_mega`, `w8c_btree_layout_drop_and_deque`, `w8a_sort_grid`, `w8d_hashbrown_indexmap_foldhash`), Wave 8 unlocks **290 strictly disjoint FDEs = 238,644 B** (`+0.285%` of `.text`), all 100% direct relocation-qualified (`0` relaxations, `14` raw-equal).

## Results Summary
- **Total strictly disjoint FDEs**: **290 windows = 238,644 B** (`+0.285%` of `.text`), across **3 crates**.
- **Raw-equal windows**: **14** (`12` `rust-core`, `2` `rust-alloc`); **0** TLS/GOTPCRELX relaxations required (100% pure direct relocation-qualified).
- **Overlap**: **0** internal overlaps, **0** overlaps against live Wave-9 `research/byte-windows.json`, and **0** overlaps against all sibling packets (including `#715` `RE-002-node115-serde-monomorph-wave3-census`).
- **License audit**: **1 / 1** locked crates.io package in `licenses.json` (`indexmap 2.7.1`: `Apache-2.0 OR MIT`) verified 100% permissive SPDX.

### Breakdown by Dependency Bucket
| Dependency Bucket | Windows | Bytes | Raw-Equal |
|---|---:|---:|---:|
| `rust-core` | 159 | 140,295 | 12 |
| `rust-alloc` | 129 | 97,492 | 2 |
| `vendored-crates` | 2 | 857 | 0 |
| **Total** | **290** | **238,644** | **14** |

### Breakdown by Match Tier
| Match Tier | Thresholds | Windows | Bytes | Raw-Equal |
|---|---|---:|---:|---:|
| `high_entropy_multi_copy` | `len >= 128`, `unmasked >= 96`, `rel*2 <= len`, `2 <= hits <= 4` | 204 | 172,740 | 8 |
| `unique_fde` | `len >= 32`, `unmasked >= 16`, `rel*2 <= len`, `hits == 1` | 86 | 65,904 | 6 |

### Breakdown by Contributing Harness (5 Locked ThinLTO Builds)
| Harness | Windows | Bytes | Raw-Equal |
|---|---:|---:|---:|
| `w8b_btree_layout_copy` | 135 | 139,530 | 11 |
| `w8e_btree_from_iter_mega` | 91 | 76,262 | 0 |
| `w8c_btree_layout_drop_and_deque` | 49 | 15,536 | 0 |
| `w8a_sort_grid` | 10 | 4,011 | 1 |
| `w8d_hashbrown_indexmap_foldhash` | 5 | 3,305 | 2 |

### Crates Matched (3)
| Crate | Windows | Bytes | Raw-Equal |
|---|---:|---:|---:|
| `rust-core:core` | 159 | 140,295 | 12 |
| `rust-alloc:alloc` | 129 | 97,492 | 2 |
| `vendored-crates:indexmap` | 2 | 857 | 0 |

## Verification
```bash
(cd research/work-items/RE-002-node115-rust-vendor-wave8-census && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rust-vendor-wave8-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_rust_vendor_wave8_census_115 -v
```
