# RE-002: Node #115 `rustc 1.95.0` Sysroot Collections & Sorting Monomorphization Census

## Scope & Attribution

- **Target binary**: `artifacts/node/115/hl-node` (Linux x86-64 ELF, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).
- **Source provenance**: Unmodified `rustc 1.95.0 (59807616e 2026-04-14)` sysroot (`core` and `alloc`, `MIT OR Apache-2.0`, see `licenses.json`) compiled in a workspace `.rlib` + `bin` layout (`harness/`) with `x86_64-unknown-linux-gnu`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`, `--offline --locked`.
- **Attribution**: Strictly dependency-tagged ONLY (`rust-core` for `core::slice::sort::*`, `rust-alloc` for `alloc::collections::{btree,vec_deque}::*` / `alloc::{raw_vec,vec}::*`), `component: "foundation"`, `source_kind: "sysroot-crate rebuild"`, **zero first-party reconstruction credit**, zero `research/progress.json` gate changes.
- **Window prefix**: `node115-coll-w12-` (consolidation-ready; does not edit `research/byte-windows.json`).

## Results

- **Matched FDEs**: **`3,536`** complete `.eh_frame` `.text` FDEs (`0` overlaps internally, vs live Wave-11 `research/byte-windows.json` `49,879` windows, and vs all committed sibling work-item packets).
- **Matched `.text` bytes**: **`2,625,379 B`** (**`+3.13591%`** of node #115's `83,719,936 B` `.text`).
- **Raw-equal bytes**: **`2,517,481 / 2,625,379 B` (`95.89%`)**, `0` non-relocation mismatches, `0` relaxations via `tools/byte_progress.compare`.
- **Deduplicated `bodies.bin`**: `315,332 B` (`307.9 KB`) across `380` unique compiled sysroot templates.
- **Dependency breakdown**:
  - `rust-core`: **`1,929,952 B`**
  - `rust-alloc`: **`695,427 B`**
- **Family breakdown**:
  - `core::slice::sort::*` (`rust-core`): **`1,798` FDEs / `1,929,952 B`**
  - `alloc::collections::btree::*` (`rust-alloc`): **`902` FDEs / `490,575 B`**
  - `alloc::vec::*` (`rust-alloc`): **`480` FDEs / `152,071 B`**
  - `alloc::collections::vec_deque::*` (`rust-alloc`): **`208` FDEs / `31,765 B`**
  - `alloc::raw_vec::*` (`rust-alloc`): **`148` FDEs / `21,016 B`**

## Airtight ELF Verification Gates

Every admitted window satisfies ALL gates enforced by `census.py --verify`:
1. **Symbol gate**: Unmodified sysroot `core::slice::sort`, `alloc::collections::btree`, `alloc::collections::vec_deque`, `alloc::raw_vec`, or `alloc::vec`; zero harness tokens (`hl_w12_coll`), zero `drop_in_place` glue.
2. **Extent & mask gate**: Complete `.eh_frame` `.text` FDE, `length >= 64 B`, `unmasked_bytes >= 48 B`, `masked_bytes * 2 <= length`, `100%` strict relocation-qualified under `tools/byte_progress.compare` (`0` relaxations).
3. **`.data.rel.ro` `Location` provenance gate**: Every PC32 relocation resolving to a `.data.rel.ro` `core::panic::Location` struct MUST point strictly to an unmodified sysroot `library/alloc/src/*` or `library/core/src/*` path (`0` first-party path leakage across all `3,536` FDEs; `703` FDEs / `940,633 B` carry direct `Location` proofs).
4. **Global disjointness**: `0` internal overlaps, `0` overlaps vs live Wave-11 `research/byte-windows.json` (excluding self-prefix `node115-coll-w12-*` post-consolidation), and `0` overlaps vs all committed sibling work-item packets.

## Verification

```bash
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-002-node115-collections-monomorph-census/census.py --verify
(cd research/work-items/RE-002-node115-collections-monomorph-census && sha256sum -c MANIFEST.sha256)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_collections_monomorph_census_115 -v
```

## #115 overlap with the orderbook BTreeMap experiment

On main at 040bdef073, the RE-002 Wave 12 verifier stopped at
0x1537060..0x15370eb. The RE-006 btree-mutation-byte-matches experiment
includes 175 BTreeMap drops in the same 139-byte ranges. Its verifier hashes
the target window and omits a registry ID, so neither the source comparison
nor the ID-based placement check could identify the duplicates.

The verifier now recognizes only that pinned experiment on #115 and
requires the exact owned interval and identical ELF and linked body hashes.
All 175 are independently covered by the unmasked Wave 12 comparison.
The RE-006 masked results remain unchanged and add no ranges to this census.

## Registry replay after 7df1729940

RE-002 integration on 83b6521d44 moved the Rust windows into external
shards. Reading only the index returned none of the 3,536 Wave 12 owners
and prevented the overlap and previous-candidate checks. The verifier
and its companion tests now use the repository's checked registry reader
to include both external and inline entries. No comparison mask changed.
