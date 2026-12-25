# Collector of the filtered bid rows (0x231d2e0)

- Component: foundation; dependencies: rust-alloc. Issues: #3906 #3919 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `38370c9a02`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (878 bytes, 806 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x231d2e0` | 878 | main | `<alloc::vec::Vec<node115_bid_row_collector::bids::Both> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<node115_bid_row_collector::bids::Both` |

Builds: `main` is `harness/Cargo.toml`, 3 units, flags `['--cfg', 'bidpush', '--cfg', 'bids', '--cfg', 'bids2', '--cfg', 'einto', '--cfg', 'growb', '--cfg', 'growmany', '--cfg', 'keys', '--cfg', 'plain', '--cfg', 'refs2', '--cfg', 'wbids', '--cfg', 'wbiter', '--cfg', 'wbtree', '--cfg', 'wide', '--cfg', 'winto', '--cfg', 'wvec']`.

0x231d2e0 (878 bytes) is `Vec::from_iter` over `filter_map` of a `vec::IntoIter` with rows of 24 bytes; the output rows have 648 bytes. Its only caller is 0x2bdf8f0
(call at 0x2be97a2).

Observed: input stride 0x18, output stride 0x288, closure 0x2c80670 called with (output slot, captures, item) in both loops; the first word of the output is 2 when the closure returns
nothing, so it is the tag of an optional part; growth through 0x231e050 with alignment 8 and size 0x288; landing pads through the glue of one row (0x23023a0) and of the vector (0x23000a0).
The names `Bid` and `Both`, the contents of the rows and the closure body are stand-ins.

The recorded copies 0x5b31b30 and 0x5b2eae0 (873 bytes, RE-010-i3919-exchange-relocations-wave3 and RE-002-node115-bole-order-collect) have the same calls. In this copy the item of the second loop has
a stack slot of its own (+0x80), because the slot of the pushed row (+0xa0) lives through the whole loop. This follows from the order in which the compiler inlines the growth
loop, which depends on the codegen units.

Build devices, no claim about the node: 3 codegen units; weights (`impl Weight` for four library types and one function in `bids`); other users of the helpers in `users`, `refs` and `wide`
(growth with other sizes and alignments, 80 element sizes for `grow_one`, a zero-sized box, a push of the same row); a second copy of the collector; `#[inline(never)]`.
The set was found by a search over optional parts and reduced to the ones that are needed. The cfg names in cases.json switch them on.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 9 referenced symbols: 4 different body; 2 not compiled by this harness; 1 equal body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<node115_bid_row_collector::bids::Both>>` | `0x23000a0` | drop_in_place of A101<80> (vector of 648-byte rows) (RE-001-node115-foundation-drop-layouts) | different body: 39 bytes built, 101 in the node |
| `core::ptr::drop_in_place::<node115_bid_row_collector::bids::Both>` | `0x23023a0` | drop_in_place of a 648-byte record element with two 296-byte halves (RE-010-i3919-exchange-entry-drop) | different body: 155 bytes built, 175 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 127 bytes built, 142 in the node |
| `<&mut node115_bid_row_collector::bids::first::{closure#0} as core::ops::function::FnMut<(n` | `0x2c80670` | Spot order of the lending liquidation at (Rust layout probe) (RE-010-node115-exchange-bole-order) | different body: 3451 bytes built, 973 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-bid-row-collector/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-bid-row-collector/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
