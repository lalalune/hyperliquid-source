# node #115: vectors collected from the iterators of a ring-or-tree map

- Component: foundation; dependencies: rust-alloc. Issues: #11390 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `445519ecc9`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 7 complete functions of the node (6,905 bytes, 6,590 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3d6e270` | 1,084 | it-own_a20_u64-u4 | `<alloc::vec::Vec<([u8; 20], u64)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<([u8; 20], u64), it::Own<[u8; 20], u64>>>::from_iter` |
| `0x3d6e6b0` | 800 | it-ref_quote_u8-u5 | `<alloc::vec::Vec<(u64, u8)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(u64, u8), core::iter::adapters::map::Map<it::Ref<u64, ([u64; 3],` |
| `0x3d70fd0` | 1,092 | it-own_quote-u4 | `<alloc::vec::Vec<(u64, u64, core::num::nonzero::NonZero<u8>)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(u64, u64, core::num::nonzero::` |
| `0x3dabed0` | 784 | it-pair_a20_v56-u4 | `<alloc::vec::Vec<(&[u8; 20], &[u64; 7])> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(&[u8; 20], &[u64; 7]), alloc::collections::btree::m` |
| `0x5accc80` | 867 | it-ref_a20_b4-u5 | `<alloc::vec::Vec<([u8; 20],` |
| `0x5b8bda0` | 1,132 | it-own_a20_u64_wrap-u4 | `<alloc::vec::Vec<(it::Wrap, u64)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<(it::Wrap, u64), core::iter::adapters::map::Map<it::Own<[u8` |
| `0x5ba2240` | 1,146 | it-fmset-u4 | `<alloc::vec::Vec<([u8; 20],` |

Builds: `it-own_a20_u64-u4` is `harness/Cargo.toml`, target `it`, 4 units, flags `['--cfg', 'row="own_a20_u64"']`; `it-own_a20_u64_wrap-u4` is `harness/Cargo.toml`, target `it`, 4 units, flags `['--cfg', 'row="own_a20_u64_wrap"']`; `it-own_quote-u4` is `harness/Cargo.toml`, target `it`, 4 units, flags `['--cfg', 'row="own_quote"']`; `it-pair_a20_v56-u4` is `harness/Cargo.toml`, target `it`, 4 units, flags `['--cfg', 'row="pair_a20_v56"']`; `it-ref_quote_u8-u5` is `harness/Cargo.toml`, target `it`, 5 units, flags `['--cfg', 'row="ref_quote_u8"']`; `it-ref_a20_b4-u5` is `harness/Cargo.toml`, target `it`, 5 units, flags `['--cfg', 'row="ref_a20_b4"']`; `it-fmset-u4` is `harness/Cargo.toml`, target `it`, 4 units, flags `['--cfg', 'row="fmset"']`.

These seven functions are `Vec::from_iter` bodies (`SpecFromIterNested::from_iter`) of the Rust library. Five of them were
generated for the iterators of the first-party map that keeps its rows in a ring (`VecDeque`) or in a `BTreeMap`; the last two in the
list below walk a tree alone.

What the node code shows:

- The iterator begins with a word that is 2 for the ring and the tree's own front-handle tag otherwise. The ring part holds two
  slice halves (borrowing) or a ring with head, length, capacity and buffer (owning).
- `0x3d6e270` and `0x5b8bda0` move 32-byte rows (20-byte key, one word) out of the owning iterator into 32-byte rows. They differ in
  the reserve helper they call and in the drop glue of the iterator, so the second one goes through a mapping adapter here.
- `0x3d70fd0` takes 40-byte rows (word key, 32-byte value) and keeps the key, the word at +0x10 of the value and the byte at +0x18.
  It stops when that byte is zero: the output row has a niche there, so the byte is a `NonZeroU8` in the harness.
- `0x3d6e6b0` borrows the same 40-byte rows and keeps the key and the byte (16-byte output rows).
- `0x5accc80` borrows 24-byte rows with alignment 1 (20-byte key, 4 bytes) and copies them.
- `0x3dabed0` collects the pairs of references of a `BTreeMap` with 20-byte keys and 56-byte values (`with_capacity` of the exact length).
- `0x5ba2240` walks a `BTreeSet` of 20-byte keys through the filter closure `0x5a321c0` (registered elsewhere) and collects 40-byte
  rows. The closure is a stand-in of the same signature here and is not compared.

What decided the match of `0x3d6e6b0`: the order of the two enum variants. With the tree first the block that returns the empty vector
moves to the end and the null test of the loop is duplicated; with the ring first the body is equal. The others were compared with the
ring first as well.

Build devices: one row type per build (`--cfg row="..."`), the unit count, two `#[inline(never)]` callers per collector, a closure
body that is too large to be inlined, and three other users of `Vec` so that the shared reserve helper keeps its arguments. Key, value
and closure types are layout stand-ins; the names are descriptive.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 13 equal body; 2 different body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<&mut it::scene::first::{closure#0} as core::ops::function::FnMut<(&[u8; 20],)>>::call_mut` | `0x5a321c0` | node-runtime validator -> staking signer_of filter_map closure [Error is a layou (RE-012-node115-node-runtime-signer-filter-map) | different body: 453 bytes built, 161 in the node |
| `<alloc::collections::btree::set::Iter<[u8; 20]> as core::iter::traits::iterator::Iterator>` | `0x5138730` | rustc 1.95.0 <alloc::collections::btree::map::Iter<K,V> as core::iter::traits::i (RE-002-node115-wave20-mono-link) | different body: 495 bytes built, 534 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-map-iter-collectors/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-map-iter-collectors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
