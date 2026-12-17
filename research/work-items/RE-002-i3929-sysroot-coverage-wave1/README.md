# RE-002 (`#3929`): Dedicated Rust Sysroot Coverage Wave 1 on Node #115

- **Target:** `artifacts/node/115/hl-node` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`)
- **Toolchain:** `rustc 1.95.0 (59807616e 2026-04-14)` (`--offline --locked`, `opt-level = 3`, `overflow-checks = true`, `lto = "thin"`, `tikv-jemallocator = "=0.6.0"`, `#![forbid(unsafe_code)]`)
- **Attribution:** Strictly Rust sysroot ONLY (`dependency` in `("rust-core", "rust-alloc")`, `component: "foundation"`, `source_kind: "sysroot-crate rebuild"`). Zero first-party credit, zero `drop_in_place`, zero vendored-crate credit, zero harness symbols.

## Summary

- **Matched FDEs:** `36` brand-new complete `.eh_frame` `.text` FDEs (`+6,214 B`, `0` non-reloc diffs, `0` overlaps with sharded `research/byte-windows/*.json` or sibling packets, `0` first-party `core::panic::Location` xrefs)
  - **`rust-alloc`:** `16` FDEs / `4,096 B` (`alloc::collections::btree::set::BTreeSet::difference` `1,961 B`, `<alloc::collections::btree::map::BTreeMap<K, V> as FromIterator>::from_iter` `761 B`, `alloc::collections::vec_deque::VecDeque::iter` `13` FDEs / `1,374 B`)
  - **`rust-core`:** `20` FDEs / `2,118 B` (`core::fmt::builders::DebugMap::entries` `859 B`, `core::panicking::assert_failed` `15 × 51 B = 765 B`, `core::slice::cmp::SlicePartialEq::equal_same_length` `312 B`, `<&T as core::fmt::Debug>::fmt` `182 B`)
- **Raw-equal bytes:** `5,949 / 6,214 B` (`95.74%` raw-equal, **`13` 100.00% raw-equal FDEs**)
- **Post-promotion safety:** `census.py` reads `byte_progress.load_registry(ROOT)` + `own_placements(ROOT, bw, "node115-i3929-sw1-")`, stores flat `bodies.bin` + per-record `source_offset`/`source_body_sha256`/`relocations` in `census.json`, and `tests/test_audit_i3929_sysroot_coverage_wave1_115.py` runs canonical staged `byte_progress.load_coverage` plus byte-corruption, `+1 B` VA shift, classifier, and poisoned-location negative controls.

## Verification

```bash
python3 -O -B research/work-items/RE-002-i3929-sysroot-coverage-wave1/census.py --verify --rebuild
python3 -O -B -m unittest tests/test_audit_i3929_sysroot_coverage_wave1_115.py
python3 tools/verify_packets.py
```
