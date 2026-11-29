# RE-002: Node #115 Rust Stdlib & Vendored Crate X-Ray Census (Wave 7)

## Scope & Target
- **Target artifact**: `artifacts/node/115/hl-node` (Linux x86-64 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Toolchain**: `rustc 1.95.0 (59807616e 2026-04-14)`, `x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `#[global_allocator] = tikv_jemallocator::Jemalloc`.
- **Attribution**: Strictly dependency-tagged ONLY (`rust-alloc`, `rust-core`, `vendored-crates`; `component: "foundation"`, `native: false`). **Zero** first-party component credit and **zero** edits to `research/byte-windows.json`, `research/progress.json`, `src/`, or generated files.
- **Wave window prefix**: `node115-rust-vendor-w7-*`.

## X-Ray Methodology
Extending Wave 5 (`740b0ee65`) and Wave 6 (`c42e4eebf`), we X-rayed all remaining uncovered `.text` FDEs in node #115 (post-Wave 8 `290cecc19`, Wave 6 `c42e4eebf`, and `serde_json` `6d9382f82`) across both `/rustc/.../library/{core,alloc,std}/` and `z_vendor/` `core::panic::Location` entries:

- **`rust-alloc` (`BTreeMap`/`BTreeSet` & `VecDeque`) + `rust-core` (`slice::sort::stable` / `driftsort` / `smallsort`)**: Two focused ThinLTO+jemalloc harnesses (`w7_stdlib_sort_btree_deque`, `w7e_btree_sort_grid2`) sweeping Hyperliquid's highest-frequency key/tuple layouts (`[u8; 20]`, `[u8; 32]`, `u64`, `u32`, `u16`, `u8`, `i64`, `usize`, `u128`, `String`, composite pairs `([u8; 20], u64/u32/u16/[u8; 20]/String)`, `(u64, u64/u32/[u8; 20]/String)`, `(String, u64/String)`) across Copy and Drop values (`[u64; 2..16]`, `(String, [u64; 2..6])`, `Vec`, `BTreeMap`, `BTreeSet`), unlocking **113 `alloc` FDEs (`104,594 B`)** and **104 `core` FDEs (`75,944 B`, `13` raw-equal)** including 2.2–2.9 KB `btree::node` and `small_sort_general_with_scratch` FDEs.
- **`serde_json = "=1.0.154"` (`features = ["raw_value"]`) + `rmp-serde = "=1.3.0"` + `serde_core = "=1.0.229"` + `chrono = "=0.4.38"` (`default-features = false`)**: Verified `$serde_json::private::RawValue` in node #115 `.rodata` (and absence of `arbitrary_precision`), unlocking `serde_json` (`5,377 B`), `serde_core` (`4,407 B`), `chrono` (`3,864 B`), and `rmp-serde` (`2,276 B`).
- **Additional exact-pinned crates**: `tokio = "=1.53.1"` (`2,112 B`), `indexmap = "=2.7.1"` (`656 B`), `revm-context = "=41.0.0"` (`518 B`), and `log4rs = "=1.3.0"` (`default-features = false`, `264 B`).

## Results Summary
- **Total strictly disjoint FDEs**: **260 windows = 200,012 B** (`+0.239%` of `.text`), across **10 crates**.
- **Raw-equal windows**: **15** (`13` `rust-core`, `2` `rust-alloc`); **0** TLS/GOTPCRELX relaxations required (100% pure direct relocation-qualified).
- **Overlap**: **0** internal overlaps, **0** overlaps against live Wave-8 `research/byte-windows.json`, and **0** overlaps against all sibling packets (including Wave 6 `c42e4eebf`, `6d9382f82`, and Slice 30 `#673`).
- **License audit**: **8 / 8** locked crates in `licenses.json` verified 100% permissive SPDX (`MIT`, `MIT OR Apache-2.0`, `Apache-2.0 OR MIT`).

### Breakdown by Dependency Bucket
| Dependency Bucket | Windows | Bytes | Raw-Equal |
|---|---:|---:|---:|
| `rust-alloc` | 113 | 104,594 | 2 |
| `rust-core` | 104 | 75,944 | 13 |
| `vendored-crates` | 43 | 19,474 | 0 |
| **Total** | **260** | **200,012** | **15** |

### Breakdown by Match Tier
| Match Tier | Thresholds | Windows | Bytes | Raw-Equal |
|---|---|---:|---:|---:|
| `high_entropy_multi_copy` | `len >= 128`, `unmasked >= 96`, `rel*2 <= len`, `2 <= hits <= 4` | 193 | 151,079 | 9 |
| `unique_fde` | `len >= 32`, `unmasked >= 16`, `rel*2 <= len`, `hits == 1` | 67 | 48,933 | 6 |

### Breakdown by Contributing Harness (6 Locked ThinLTO Builds)
| Harness | Windows | Bytes | Raw-Equal |
|---|---:|---:|---:|
| `w7_stdlib_sort_btree_deque` | 136 | 115,254 | 5 |
| `w7e_btree_sort_grid2` | 72 | 60,873 | 9 |
| `w7_serde_json_rmp_exact` | 35 | 17,162 | 0 |
| `w7_tokio_tower_openssl_net` | 7 | 2,376 | 0 |
| `w7f_std_once_tls_hash_vec` | 5 | 2,363 | 1 |
| `w7_evm_alloy_revm_crypto` | 5 | 1,984 | 0 |

### Crates Matched (10)
| Crate | Windows | Bytes | Raw-Equal |
|---|---:|---:|---:|
| `rust-alloc:alloc` | 113 | 104,594 | 2 |
| `rust-core:core` | 104 | 75,944 | 13 |
| `vendored-crates:serde_json` | 7 | 5,377 | 0 |
| `vendored-crates:serde_core` | 7 | 4,407 | 0 |
| `vendored-crates:chrono` | 11 | 3,864 | 0 |
| `vendored-crates:rmp-serde` | 8 | 2,276 | 0 |
| `vendored-crates:tokio` | 6 | 2,112 | 0 |
| `vendored-crates:indexmap` | 2 | 656 | 0 |
| `vendored-crates:revm-context` | 1 | 518 | 0 |
| `vendored-crates:log4rs` | 1 | 264 | 0 |

## Verification
```bash
(cd research/work-items/RE-002-node115-rust-vendor-wave7-census && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-rust-vendor-wave7-census/census.py --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_rust_vendor_wave7_census_115 -v
```
