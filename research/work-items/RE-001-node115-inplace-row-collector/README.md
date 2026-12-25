# In-place collection of 648-byte rows

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `28d9c4c2ad`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (333 bytes, 297 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x231be40` | 333 | main | `alloc::vec::in_place_collect::from_iter_in_place::<core::iter::adapters::GenericShunt<core::iter::adapters::map::Map<alloc::vec::into_iter::IntoIter<n` |

Builds: `main` is `harness/Cargo.toml`, 4 units, flags `['--cfg', 'bids', '--cfg', 'folds', '--cfg', 'route', '--cfg', 'wbids', '--cfg', 'wfilter', '--cfg', 'wroute']`.

0x231be40 is `alloc::vec::in_place_collect::from_iter_in_place`: rows of 648 bytes are mapped by a fallible closure of two words and
collected into the buffer they came from. Its only caller is 0x2c22790.

Observed: source and output rows both have 0x288 bytes; the write loop is the `try_fold` 0x27058e0, called with the buffer start twice, the buffer end,
the two captured words and the address of the residual (at +0x30 of the iterator); the remaining input rows are dropped twice (0x2776f90, once for the
taken-over iterator, once for the emptied one); landing pads through 0x2307c30 (output rows and buffer) and 0x2826700 (input iterator).

The exception table separates the two row types: the drop of the output rows (0x2307c30) has no landing pad of its own, the drop of the input rows and
of the input iterator has. With one row type for both sides the code is equal and the exception table is not. So input and output are modelled as two types of
equal size, and only the drop of the input row can unwind. That they are two types in the node is an inference; the same table
would follow if the glue of the input rows were merely compiled in another unit. Row contents, error type and closure body are stand-ins.

Build devices, no claim about the node: 4 codegen units, weights on `iter::FilterMap` and the calling modules, extra folds, a second collector (`bids`)
that only takes part in the unit merging and is not equal to a node function, `#[inline(never)]`, a drop that can panic.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 7 referenced symbols: 3 different body; 1 same length; 1 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::in_place_drop::InPlaceDstDataSrcBufDrop<node115_bid` | `0x2307c30` | staged exchange entries cleanup model, original type unknown (second) (RE-010-i3919-exchange-relocations-wave3) | same length, 7 fixed bytes differ |
| `core::ptr::drop_in_place::<[node115_bid_row_collectors::Leg]>` | `0x2776f90` | Cleanup: entry (RE-001-i3929-paired-row-guards) | different body: 151 bytes built, 252 in the node |
| `<alloc::vec::into_iter::IntoIter<node115_bid_row_collectors::Leg> as core::iter::traits::i` | `0x27058e0` | same compiled body as node115-re004-spot-route-fold-58688c0, but 1 of 4 callee/d (RE-001-node115-exact-copy-registration) | different body: 412 bytes built, 525 in the node |
| `<alloc::vec::into_iter::IntoIter<node115_bid_row_collectors::Leg> as core::ops::drop::Drop` | `0x2826700` | paired row iterator cleanup model, original type unknown (second) (RE-001-i3906-iterator-tag-loops) | different body: 242 bytes built, 68 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-inplace-row-collector/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-inplace-row-collector/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
