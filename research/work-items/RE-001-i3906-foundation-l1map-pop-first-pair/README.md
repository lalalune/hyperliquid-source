# RE-001-i3906-foundation-l1map-pop-first-pair

Independent Rust 1.95.0 thin-LTO reconstruction and deterministic double-build verification of two uncovered Node `#115` `foundation` (`#3906`) `base::l1_map::L1Map::pop_first` `.eh_frame` FDEs (`+1,040 B` net-new `.text`, `1,001 / 1,040 B` raw-equal, `12` ELF relocations, `0` non-relocation differences).

## Target binding

- **Artifact:** Linux x86-64 `hl-node` release `#115`
- **Target SHA-256:** `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- **Component:** `foundation` (`#3906`)
- **`bodies.bin` SHA-256:** `c8f1fab5cca3246fe0f1d5c4e77a50fc193b919ec6819bc0d1701e53451f9de9` (`1,040 B`)

## Matched windows

| Window ID | Target VA Range | Length | Raw-Equal | ELF Relocs | Non-Reloc Diffs | Source SHA-256 |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| `node115-fp-foundation-l1map-pop-first-4de3f20` | `0x4de3f20..0x4de4103` | `483 B` | `464 / 483 B` (`96.07%`) | `6` | `0` | `ae379e1c246fb568...` |
| `node115-fp-foundation-l1map-pop-first-4de4110` | `0x4de4110..0x4de433d` | `557 B` | `537 / 557 B` (`96.41%`) | `6` | `0` | `d265f0973d76150a...` |
| **Total** | **2 complete FDEs** | **`1,040 B`** | **`1,001 / 1,040 B` (`96.25%`)** | **`12`** | **`0`** | — |

## Observations vs. inferred stand-in types

### Binary-grounded observations
- Both functions implement `base::l1_map::L1Map<K, V>::pop_first`:
  - Dispatch on `Entries::Small(VecDeque<(K, V)>)` (`pop_front`) vs. `Entries::Large(BTreeMap<K, V>)` (out-of-line `BTreeMap::pop_first`).
  - Demote `Entries::Large` back to `Entries::Small` via `std::mem::take(tree).into_iter().collect()` when `tree.len() < 32` (`MIN_LARGE = 32`).
- **`0x4de3f20..0x4de4103` (`483 B`):** 64-byte `(K, V)` row (`Option<Vec<u64>>` niche `0x8000_0000_0000_0001` at `+8`, `Drop` on both key and value). All 6 ELF relocations align with Node `#115` targets:
  - `+0x034` (`R_X86_64_PLT32`): `BTreeMap::pop_first` (`0x51d9e00`)
  - `+0x139` (`R_X86_64_PLT32`): `Vec::SpecFromIter::from_iter` (`0x5ba10e0`)
  - `+0x151` (`R_X86_64_PLT32`): `<BTreeMap as Drop>::drop` (`0x524ad30`)
  - `+0x1d1` (`R_X86_64_PLT32`): `drop_in_place<(K, V)>` (`0x4de7c20`)
  - `+0x1d9` (`R_X86_64_PLT32`): `_Unwind_Resume@plt` (`0x63f0a50`)
  - `+0x1df` (`R_X86_64_GOTPCREL`): `core::panicking::panic_in_cleanup` GOT slot (`0x64df4c0`)
- **`0x4de4110..0x4de433d` (`557 B`):** 32-byte `(K, V)` row with explicit `Option` discriminant (`0`/`1`) and inlined `BTreeMap::drop` unwind path. All 6 ELF relocations align with Node `#115` targets:
  - `+0x039` (`R_X86_64_PLT32`): `BTreeMap::pop_first` (`0x51d9aa0`)
  - `+0x13a` (`R_X86_64_PLT32`): `Vec::SpecFromIter::from_iter` (`0x5b841f0`)
  - `+0x1a4` (`R_X86_64_PLT32`): `<btree_map::IntoIter as Drop>::drop` (`0x5252730`)
  - `+0x21b` (`R_X86_64_PLT32`): `<BTreeMap as Drop>::drop` (`0x5242510`)
  - `+0x223` (`R_X86_64_PLT32`): `_Unwind_Resume@plt` (`0x63f0a50`)
  - `+0x229` (`R_X86_64_GOTPCREL`): `core::panicking::panic_in_cleanup` GOT slot (`0x64df4c0`)

### Inferred stand-ins & unknowns
- Stand-in type names `KDrop`, `V56A`, and `V24 = BTreeMap<u64, [u32; 3]>` represent the exact ABI layouts, niches, and drop glue observed in the `#115` FDEs; the original domain struct names for those two instantiations are not encoded in the stripped `.text` bodies.

## Build, controls, and reproduction

The `probe/` workspace uses `#![forbid(unsafe_code)]`, `rustc +1.95.0 --offline --locked`, zero `-Z` flags, and only 6 repo-vendored packages (`tikv-jemallocator =0.6.0` and its transitive C/libc build dependencies via relative `[patch.crates-io]` paths).

```bash
python3 -O -B research/work-items/RE-001-i3906-foundation-l1map-pop-first-pair/verify.py --rebuild --double-build
python3 -O -B -m unittest tests/test_foundation_i3906_l1map_pop_first_pair_115.py
```

Negative controls verified on every rebuild:
1. Compiled source mutation (`--features control_min_large_16`, `MIN_LARGE = 16`): rejected on `2/2` targets.
2. Non-relocation single-byte flips (first, middle, last non-reloc byte per window): `6/6` rejected.
3. Single relocation omission (every relocation individually removed): `12/12` rejected.
4. `cargo +1.95.0 test --lib --offline --locked -p base` (`-D warnings`): `4/4` unit tests pass.
