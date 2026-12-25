# Exchange batch result collectors: Vec::from_iter over vec::IntoIter

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `4a0f8d218d`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (1,374 bytes, 1,250 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x231b210` | 348 | main | `<alloc::vec::Vec<node115_exchange_batch_collectors::Placed> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<node115_exchange_batch_collectors` |
| `0x231bad0` | 348 | main | `<alloc::vec::Vec<node115_exchange_batch_collectors::Placed> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<node115_exchange_batch_collectors` |
| `0x231d060` | 339 | main | `<alloc::vec::Vec<node115_exchange_batch_collectors::Modified> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<node115_exchange_batch_collecto` |
| `0x231d720` | 339 | main | `<alloc::vec::Vec<node115_exchange_batch_collectors::Modified> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<node115_exchange_batch_collecto` |

Builds: `main` is `harness/Cargo.toml`, 6 units, flags `['--cfg', 'folds', '--cfg', 'modify', '--cfg', 'place', '--cfg', 'winto', '--cfg', 'wmodify', '--cfg', 'wplace', '--cfg', 'wmap', '--cfg', 'wenum']`.

Four copies of `SpecFromIterNested::from_iter` that the order batches of the exchange call. 0x231d060 and 0x231d720 map `vec::IntoIter` of 72-byte
rows to 168-byte rows (alignment 8) with a closure of six words; their only callers are 0x23da5f0 and 0x23dafd0. 0x231b210 and 0x231bad0 do the
same over `Enumerate`, closure of five words, output rows of 112 bytes (alignment 16); their only caller is 0x2c28f20.

Observed: input stride 0x48, output size and alignment (allocation size, `handle_error` arguments), capture count (words copied to the fold), the folds
0x2703230, 0x2703da0, 0x27039f0 and 0x27044f0 as call targets, `drop_in_place` of the output vector (0x22fc7f0, 0x23107f0) in the landing pad, and a
`panic_in_cleanup` pad, so the drop of an output row can unwind. The contents of the rows and the captures are stand-ins. The four folds are not compared.

The recording copies of the same collectors (0x5b30830, 0x5b32350 and others, RE-001-node115-alloc-from-iter-map-rows) compute the allocation size after
the capacity check, these copies before it. This follows from the codegen units, as RE-027-i3924-central-cancel-collector found: the early form needs the
collector in the unit of `RawVecInner::try_allocate_in`. In addition the order in which iterator and captures are copied needs `Map::fold` and
`Enumerate::fold` in another unit than the collector.

Build devices, no claim about the node: 6 codegen units; weights (`impl Weight` for `vec::IntoIter`, `iter::Map`, `iter::Enumerate`, and one function in each
of the modules `place` and `modify`) that keep those units apart; four extra folds; two callers per collector type; `#[inline(never)]`; a drop that can panic.
The cfg names in cases.json switch these parts on.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 11 referenced symbols: 6 different body; 2 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<node115_exchange_batch_collectors::Placed>>` | `0x22fc7f0` | ABCI batch input vector drop (RE-009-node115-abci-group-placement) | different body: 219 bytes built, 226 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<node115_exchange_batch_collectors::Modified>>` | `0x23107f0` | core (rustc 1.95.0) drop_in_place::<Vec<T>>, element size 0xa8, align 8, out-of- (RE-001-i3906-foundation-relocations-wave3) | different body: 225 bytes built, 194 in the node |
| `<alloc::vec::into_iter::IntoIter<node115_exchange_batch_collectors::Order> as core::iter::` | `0x27039f0` | nothing | different body: 238 bytes built, 930 in the node |
| `<alloc::vec::into_iter::IntoIter<node115_exchange_batch_collectors::Order> as core::iter::` | `0x27044f0` | nothing | different body: 238 bytes built, 930 in the node |
| `<alloc::vec::into_iter::IntoIter<node115_exchange_batch_collectors::Order> as core::iter::` | `0x2703230` | UNMATCHED vec::IntoIter<Order>::fold, clearinghouse batch collect, unmatched ext (RE-005-node115-clearinghouse-fold) | different body: 316 bytes built, 1969 in the node |
| `<alloc::vec::into_iter::IntoIter<node115_exchange_batch_collectors::Order> as core::iter::` | `0x2703da0` | nothing | different body: 316 bytes built, 1858 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-exchange-batch-collectors/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-exchange-batch-collectors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
