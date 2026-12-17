# RE-002 · Unmatched Rust 1.95.0 `core::slice::sort`, `VecDeque`, and `RawVec` FDE census

Issue #3929 (Node #115 acceptance audit — unmatched Rust `core`/`alloc` monomorphization closure).
Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (`artifacts/node/115/hl-node`).

## Bounded question and result

Which remaining uncovered complete `.eh_frame` `.text` FDEs in node #115 are unmodified
`rustc 1.95.0` (`59807616e 2026-04-14`) `core::slice::sort` (stable driftsort/quicksort,
unstable heapsort/quicksort, shared smallsort/pivot with ZST, captured-context, function-pointer,
and key-inlined comparators), `alloc::collections::VecDeque` (`Clone`, `wrap_copy`,
`shrink_to::Guard::drop`), and `alloc::raw_vec::RawVec::grow_one` monomorphizations reproducible
offline with **zero external crates** and `#![forbid(unsafe_code)]`?

Rebuilding three clean, zero-dependency Rust modules (`sort_vdq`, `sort_key`, `sort_extra`)
offline with `rustc +1.95.0 --edition=2021 -C opt-level=3 -C overflow-checks=yes -C lto=thin -C save-temps -C codegen-units=16`
matches **68 brand-new complete `.eh_frame` `.text` FDEs (+56,786 B)**, **54,857 raw-equal bytes
(96.60%)**, **5 fully 100% raw-equal FDEs** (`relocations: null`), **0 non-relocation differences**,
**0 relaxations**, **0 overlaps**, and **0 non-sysroot Location rejections**:

| Dependency | New FDEs | Bytes | Raw-equal bytes | Raw-equal % |
| --- | ---: | ---: | ---: | ---: |
| `rust-core` | 50 | 51,207 | 49,559 | 96.78% |
| `rust-alloc` | 18 | 5,579 | 5,298 | 94.96% |
| **Total** | **68** | **56,786** | **54,857** | **96.60%** |

By sysroot family:

| Family | FDEs | Bytes |
| --- | ---: | ---: |
| `core::slice::sort::stable` (`drift::sort`, `quicksort`) | 18 | 32,425 |
| `core::slice::sort::shared` (`small_sort_general_with_scratch`, `insertion_sort_shift_left`, `median3_rec`) | 28 | 16,053 |
| `<alloc::collections::vec_deque::VecDeque<T,A> as core::clone::Clone>::clone` | 3 | 3,052 |
| `core::slice::sort::unstable` | 4 | 2,729 |
| `<alloc::collections::vec_deque::VecDeque<T,A>::shrink_to::Guard<T,A> as Drop>::drop` | 6 | 912 |
| `alloc::collections::vec_deque::VecDeque<T,A>::wrap_copy` | 1 | 815 |
| `alloc::raw_vec::RawVec<T,A>::grow_one` | 8 | 800 |
| **Total** | **68** | **56,786** |

By harness module: `sort_vdq` 36 FDEs, `sort_key` 19 FDEs, `sort_extra` 13 FDEs (`36` unique compiled bodies in `bodies.bin`, `26,670` B, SHA-256 `ec69bd174c7d3f068204527171cedca1124615c29e4ee790cc36eeb00ee8cb18`).

## Method, controls, and limits

1. **Strict attribution:** Every window is tagged `component: "foundation"` and `dependency: "rust-core"` or `"rust-alloc"` (zero first-party credit; zero component gate changes).
2. **Adversarial gates (`census.py`):**
   - Complete `.eh_frame` `.text` FDE extent match (`MIN_BYTES = 64`, `MIN_UNMASKED_BYTES = 48`, masked bytes `<= length / 2`).
   - `classify_symbol` admits only unmodified `core`/`alloc`/`std` generics and rejects harness symbols, closures, and non-collection `drop_in_place`.
   - PIE `.data.rel.ro` `Location` gate rejects any window whose relocated `core::panic::Location` does not point under `/rustc/59807616e` (`8` Location-proven windows, `0` non-sysroot rejections).
   - `byte_progress.compare` requires `0` non-relocation differences and `0` relaxations (PC32=2, PLT32=4, GOTPCREL=9, GOTPCRELX=41/42 only).
   - Strict zero internal overlaps and zero overlaps with `research/byte-windows.json`.
3. **Negative & corruption controls (`tests/test_audit_i8597_sysroot_sort_vdq_census_115.py`):**
   - 1-bit flip in an unmasked byte fails `byte_progress.compare` on all `68/68` windows.
   - Truncated FDE extent raises `ValueError`.
   - Poisoned first-party `Location` (`l1/src/exchange.rs`) fails `check_location_gate`.
   - Harness and closure symbols are rejected by `classify_symbol`.
   - Full staged `byte_progress.load_coverage` passes with 0 overlaps.
4. **Limits:** All 68 windows are dependency-tagged (`rust-core`/`rust-alloc`) and establish no first-party component gate. Relocation-masked fields (63 windows with relocations; 5 already 100% raw-equal) remain open for follow-up placement. No captured binary was executed. All matched sysroot code is dual-licensed MIT / Apache-2.0 (`rustc 1.95.0`).

## Offline replay

Environment: Linux x86-64, `rustc 1.95.0 (59807616e 2026-04-14)`, Python 3.14.10, zero external crates, offline.

```bash
p=research/work-items/RE-002-i3929-sysroot-sort-vdq-census
(cd "$p" && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 "$p/census.py" --verify
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest -v tests/test_audit_i8597_sysroot_sort_vdq_census_115.py
```

Raw build and verification output is recorded in [offline.log](offline.log).
