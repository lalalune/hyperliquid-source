# RE-001-i3906-foundation-l1map-iter-wave1

Clean-room `#![forbid(unsafe_code)]` Rust reconstruction of **32** previously uncovered first-party `foundation` (`base/src/l1_map`) iterator `.eh_frame` `.text` FDEs (`+17,832 B`) in Linux x86-64 node `#115` (`SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`).

## Summary

- **Target binary:** Linux x86-64 node `#115`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- **Toolchain & flags:** `rustc 1.95.0 (59807616e 2026-04-14)`, `--edition=2021 --crate-type=lib --crate-name=foundation_l1map_iter_wave1 --emit=obj -C opt-level=3 -C overflow-checks=on -C codegen-units=16`, zero external Cargo dependencies.
- **Reconstructed functions (`32` FDEs / `17,832 B`, `0` non-relocation byte diffs):**
  - **30 / 30 uncovered `L1Map::IterMut::next` FDEs (`17,692 B` across 20 `(K, V)` layouts in 4 CGUs):** all **120 / 120** relocations placed strictly zero-peeking (`100.00%` raw-equal: **`17,692 / 17,692 B`**, **`30` newly 100% raw-equal windows**).
  - **2 / 2 uncovered `L1Map::Iter::next` FDEs (`0x4504fe0` & `0x4505030`, `2 × 70 B = 140 B`, outlined `next_large`):** `132 / 140 B` raw-equal with their 2 per-instance `R_X86_64_PLT32` direct-call displacements honestly masked (`0` non-reloc diffs).
- **Totals:** `17,824 / 17,832 B` (`99.96%`) raw-equal, `0` non-reloc diffs, `120` zero-peeking relocations placed, `2` surviving masked relocations (`8 B`).

## Zero-Peeking Relocation Placement

During placement, `verify.py` never reads target `.text` bytes of any of the 32 target FDEs:

1. **Unique `core::panicking::panic_nounwind` `.got` slot (`0x64df830`):** extracted from held-out registered witness `node115-fees-reward-rows-4506370` (`0x4506370..0x45065c0`, strictly disjoint from all 32 targets) and verified against `.rela.dyn` and `.got` bounds.
2. **Four CGU `navigate.rs` `(560, 47)` / `(173, 36)` `.data.rel.ro` `Location` pairs:** enumerated directly from `.rodata` + `.rela.dyn` + `.data.rel.ro` (`4` pairs total in the entire binary: `0x64376e8/0x6437700`, `0x6460d28/0x6460d40`, `0x648f338/0x648f350`, `0x649dd40/0x649dd58`), then matched 1-to-1 to the 4 CGUs via the nearest `.data.rel.ro` reference in 4 held-out disjoint registered witnesses (`node115-w4-thinlto-rust-alloc-262d990`, `node115-btl-2ecee00`, `node115-json-vec-integers-4504e20`, `node115-fp-elf-root-list-4e1a740`), each with `> 5×` margin over the second-nearest pair.

## Verification & Controls

- **Double-build determinism:** `python3 -O -B research/work-items/RE-001-i3906-foundation-l1map-iter-wave1/verify.py --double-build`
- **Rust unit tests:** `cargo +1.95.0 test --manifest-path research/work-items/RE-001-i3906-foundation-l1map-iter-wave1/crate/Cargo.toml --offline --locked`
- **Python verification suite:** `python3 -O -B -m unittest tests/test_foundation_i3906_l1map_iter_wave1_115.py`
- **Negative controls (100% rejected):** `32/32` truncations, `32/32` `.text` shifts (`+1` and `+4`), `17,824/17,824` single-bit flips across every unmasked byte, `120/120` placed-relocation `+8` perturbations, and wrong target digest check.
