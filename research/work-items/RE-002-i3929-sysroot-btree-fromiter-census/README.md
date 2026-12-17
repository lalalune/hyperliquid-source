# RE-002 · Unmatched Rust 1.95.0 `Vec::SpecFromIter` and `driftsort_main` FDE census

Issue #3929 (Node #115 acceptance audit — unmatched Rust `alloc`/`core` monomorphization closure).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Which remaining uncovered complete `.eh_frame` `.text` FDEs in node #115 are unmodified
`rustc 1.95.0` (`59807616e 2026-04-14`) `alloc::vec::SpecFromIter` and
`core::slice::sort::stable::driftsort_main` monomorphizations (reached via `BTreeMap::from_iter`
and large-layout `Vec`/`sort` instantiations) when built offline with zero external crates
and the `tikv-jemallocator` 0.6.0 `GlobalAlloc` ABI shim (`jem_abi.rs`)?

Rebuilding `harness/bt_big.rs` offline with `rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps -C codegen-units=16`
matches **23 brand-new complete `.eh_frame` `.text` FDEs (+7,350 B)**, **6,627 raw-equal bytes
(90.16%)**, **0 non-relocation differences**, **0 relaxations**, **0 overlaps** with
`research/byte-windows.json` or Batch 2 (`node115-i3929-sv-*`), and **0 non-sysroot Location
rejections**:

| Dependency | New FDEs | Bytes | Raw-equal bytes | Raw-equal % |
| --- | ---: | ---: | ---: | ---: |
| `rust-alloc` | 12 | 4,512 | 4,130 | 91.53% |
| `rust-core` | 11 | 2,838 | 2,497 | 87.98% |
| **Total** | **23** | **7,350** | **6,627** | **90.16%** |

By sysroot family:

| Family | FDEs | Bytes |
| --- | ---: | ---: |
| `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T,I>>::from_iter` | 12 | 4,512 |
| `core::slice::sort::stable::driftsort_main` | 11 | 2,838 |
| **Total** | **23** | **7,350** |

`bodies.bin`: `8` unique compiled bodies, `2,418` B, SHA-256
`5fb09f2fcb53adde8a555ec22fef177824f554da52496cf5e4a88b6c899f6478`.

## Method, controls, and limits

1. **Strict attribution:** Every window is tagged `component: "foundation"` and `dependency: "rust-alloc"` or `"rust-core"` (zero first-party credit; zero component gate changes).
2. **Global allocator ABI (`harness/jem_abi.rs`):** Zero-dependency `GlobalAlloc` adapter matching `tikv-jemallocator` 0.6.0's `_rjem_je_{malloc,mallocx,calloc,realloc,rallocx,sdallocx}` lowering; `harness/bt_big.rs` and `harness/main.rs` enforce `#![forbid(unsafe_code)]`.
3. **Adversarial gates (`census.py`):**
   - Complete `.eh_frame` `.text` FDE extent match (`MIN_BYTES = 64`, `MIN_UNMASKED_BYTES = 48`, masked bytes `<= length / 2`).
   - `classify_symbol` admits only unmodified `core`/`alloc`/`std` generics and rejects harness symbols, closures, and non-collection `drop_in_place`.
   - PIE `.data.rel.ro` `Location` gate rejects any non-sysroot `Location` (`0` rejections).
   - `byte_progress.compare` requires `0` non-relocation differences and `0` relaxations.
   - Strict zero internal overlaps and zero overlaps with `research/byte-windows.json`.
4. **Negative & corruption controls (`tests/test_audit_i8597_sysroot_btree_fromiter_census_115.py`):**
   - 1-bit flip in an unmasked byte fails `byte_progress.compare` on all `23/23` windows.
   - Truncated FDE extent raises `ValueError`.
   - Poisoned first-party `Location` (`l1/src/exchange.rs`) fails `check_location_gate`.
   - Harness and closure symbols are rejected by `classify_symbol`.
   - Full staged `byte_progress.load_coverage` passes with 0 overlaps.
5. **Limits:** All 23 windows are dependency-tagged (`rust-alloc`/`rust-core`), establish no first-party component gate, and keep their `SHT_RELA` relocation slots masked for follow-up placement. No captured binary was executed. All matched sysroot code is dual-licensed MIT / Apache-2.0 (`rustc 1.95.0`).

## Offline replay

Environment: Linux x86-64, `rustc 1.95.0 (59807616e 2026-04-14)`, Python 3.14.10, zero external crates, offline.

```bash
p=research/work-items/RE-002-i3929-sysroot-btree-fromiter-census
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_audit_i8597_sysroot_btree_fromiter_census_115.py
```

Raw build and verification output is recorded in [offline.log](offline.log).
