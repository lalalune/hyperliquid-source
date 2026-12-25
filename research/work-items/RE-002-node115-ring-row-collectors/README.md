# node #115: vectors collected from ring and tree rows when a ring-or-tree map changes its form

- Component: foundation; dependencies: rust-alloc. Issues: #11390 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `ae09ee2026`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 7 complete functions of the node (5,598 bytes, 5,273 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2345470` | 769 | one-u64_vu64-u4 | `<alloc::vec::Vec<(u64, alloc::vec::Vec<u64>)> as alloc::vec::spec_from_iter::SpecFromIter<(u64, alloc::vec::Vec<u64>), alloc::collections::btree::map:` |
| `0x2350ef0` | 916 | one-a20_bt-caps-rows-u3 | `<alloc::vec::Vec<([u8; 20], alloc::collections::btree::map::BTreeMap<u64, u64>)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<([u8; 20], a` |
| `0x235cf90` | 916 | one-a20_bt-caps-rows-u3 | `<alloc::vec::Vec<([u8; 20], alloc::collections::btree::map::BTreeMap<u64, u64>)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<([u8; 20], a` |
| `0x2367f50` | 523 | o-u2 | `<alloc::vec::Vec<(u64, bool)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(u64, bool), alloc::collections::vec_deque::into_iter::IntoIter` |
| `0x23692f0` | 769 | one-u64_vu64-u4 | `<alloc::vec::Vec<(u64, alloc::vec::Vec<u64>)> as alloc::vec::spec_from_iter::SpecFromIter<(u64, alloc::vec::Vec<u64>), alloc::collections::btree::map:` |
| `0x2373ea0` | 521 | o-u2 | `<alloc::vec::Vec<(core::num::nonzero::NonZero<i32>, u64)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(core::num::nonzero::NonZero<i32>, ` |
| `0x3dc38f0` | 1,184 | one-a20_ss112-caps-norec-nodem-u8 | `<alloc::vec::Vec<([u8; 20], (alloc::string::String, alloc::string::String,` |

Builds: `o-u2` is `harness/Cargo.toml`, target `o`, 2 units; `one-u64_vu64-u4` is `harness/Cargo.toml`, target `one`, 4 units, flags `['--cfg', 'row="u64_vu64"']`; `one-a20_bt-caps-rows-u3` is `harness/Cargo.toml`, target `one`, 3 units, flags `['--cfg', 'row="a20_bt"', '--cfg', 'caps', '--cfg', 'rows']`; `one-a20_ss112-caps-norec-nodem-u8` is `harness/Cargo.toml`, target `one`, 8 units, flags `['--cfg', 'row="a20_ss112"', '--cfg', 'caps', '--cfg', 'norec', '--cfg', 'nodem']`.

All seven functions are `Vec::from_iter` bodies of the Rust library over owning iterators.

What the node code shows:

- `0x2367f50` moves 16-byte rows (one word and a byte) out of a `VecDeque`, `0x2373ea0` moves 16-byte rows (a 32-bit value and a word).
  Both walk the two halves of the ring with an unrolled copy loop and free the ring's buffer.
- `0x2350ef0` and `0x235cf90` move 48-byte rows (20-byte key and a value of three words with drop glue) out of a `VecDeque` and drop the
  rows that are left. They are two instances of one body: only the drop glue they call differs (`0x2303e20` and `0x24fba40` against
  `0x2300ab0` and `0x2500360`).
- `0x3dc38f0` moves 112-byte rows with drop glue out of a `VecDeque`; the drop of what is left in the ring is a call to `0x458e950`.
- `0x2345470` and `0x23692f0` have the same bytes and the same callees. They take 32-byte rows out of a `BTreeMap` through
  `IntoIter::dying_next` (`0x2441210`).

The harness models one place where such vectors arise: a map that keeps few rows in a ring and many rows in a tree is promoted
(`VecDeque` to `BTreeMap`, which collects into a vector first) and demoted (`BTreeMap` to `VecDeque`, which does the same). That these
seven bodies belong to such a map is inferred from the row layouts, not from their callers.

Build devices: binary `o` instantiates 27 row types next to 48 plain integer functions, so that the callers form one unit and the library
code the other; binary `one` has one row type per build (`--cfg row="..."`). The switches `caps` (vectors of four alignments keep the
layout argument of the shared allocation helper), `rows` (one more caller), `norec` and `nodem` (fewer callers) and the unit count select
what is inlined. Row types are layout stand-ins; the names are descriptive.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 8 equal body; 5 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<([u8; 20], alloc::collections::btree::map::BTre` | `0x2300ab0` | core (rustc-1.95.0-sysroot) drop_in_place for an L1Map row layout [stand-in type (RE-001-node115-alt-l1map-tree-values) | different body: 192 bytes built, 356 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<([u8; 20], alloc::collections::btree::map::BTre` | `0x2303e20` | core (rustc-1.95.0-sysroot) drop_in_place for an L1Map row layout [stand-in type (RE-001-node115-alt-l1map-tree-values) | different body: 192 bytes built, 356 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 117 bytes built, 142 in the node |
| `<alloc::collections::vec_deque::VecDeque<([u8; 20], alloc::collections::btree::map::BTreeM` | `0x24fba40` | alloc (rustc-1.95.0-sysroot) drop for an L1Map row layout [stand-in types] (RE-001-node115-alt-l1map-tree-values) | different body: 294 bytes built, 632 in the node |
| `<alloc::collections::vec_deque::VecDeque<([u8; 20], alloc::collections::btree::map::BTreeM` | `0x2500360` | alloc (rustc-1.95.0-sysroot) drop for an L1Map row layout [stand-in types] (RE-001-node115-alt-l1map-tree-values) | different body: 294 bytes built, 632 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-ring-row-collectors/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-ring-row-collectors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
