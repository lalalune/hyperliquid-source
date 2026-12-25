# Exchange row collectors: Vec::from_iter over mapped and filtered vec::IntoIter

- Component: foundation; dependencies: rust-alloc. Issues: #11390, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `e2b20b1871`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (2,770 bytes, 2,636 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x231ad80` | 315 | main | `<alloc::vec::Vec<node115_exchange_row_collectors::Placed> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<node115_exchange_row_collectors::Pl` |
| `0x231c0c0` | 315 | main | `<alloc::vec::Vec<node115_exchange_row_collectors::Placed> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<node115_exchange_row_collectors::Pl` |
| `0x231c6b0` | 1,070 | main | `<alloc::vec::Vec<node115_exchange_row_collectors::Slice> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<node115_exchange_row_collectors::Sli` |
| `0x231cc30` | 1,070 | main | `<alloc::vec::Vec<node115_exchange_row_collectors::Slice> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<node115_exchange_row_collectors::Sli` |

Builds: `main` is `harness/Cargo.toml`, 7 units, flags `['--cfg', 'place', '--cfg', 'slice', '--cfg', 'route', '--cfg', 'winto', '--cfg', 'wmap', '--cfg', 'wfilter', '--cfg', 'wplace', '--cfg', 'wslice', '--cfg', 'wroute', '--cfg', 'folds', '--cfg', 'droprows']`.

Two pairs of `SpecFromIterNested::from_iter` copies.

* 0x231ad80 and 0x231c0c0 (315 bytes each): `vec::IntoIter` of 112-byte rows mapped to 160-byte rows of alignment 16 by a closure of one word.
* 0x231c6b0 and 0x231cc30 (1,070 bytes each): `vec::IntoIter` of 32-byte rows through `filter_map` with a closure of six words; output rows of 112 bytes
  whose first word is a two-valued tag (value 2 means that the closure returned nothing). The caller of 0x231c6b0, 0x2d31530, is the TWAP due drain; the closure is
  called at 0x2dd4530 and is not compared.

Observed: strides, output sizes and alignments, first allocation of four rows (0x1c0 bytes), the 0x50-byte iterator copy, call targets and landing pads.
Row contents, captures and closure bodies are stand-ins; the closure bodies are only long enough to stay calls.

The recording copies of the same collectors (0x5b319f0; 0x5b315b0, RE-002-node115-twap-slice-collect) have other bodies: they compute the allocation size after the
capacity check, and the filtered one has a larger frame. Here the collector shares its codegen unit with `RawVecInner::try_allocate_in`, as in
RE-027-i3924-central-cancel-collector. The same source gives the recording lengths (309 and 1,077 bytes) at 8 units, where the two are in different units.

Build devices, no claim about the node: 7 codegen units; weights on `vec::IntoIter`, `iter::Map`, `iter::FilterMap` and the calling modules that keep those
units apart; extra folds; a third collector (`route`) and a user of its rows, which only take part in the unit merging; `#[inline(never)]`; a drop that can panic.
The cfg names in cases.json switch these parts on.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 12 referenced symbols: 7 different body; 2 equal body; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<node115_exchange_row_collectors::Placed>>` | `0x2300e30` | drop_in_place::<Vec<T1>> (codegen-unit copy 2) (RE-010-i3919-exchange-relocations-wave2) | different body: 227 bytes built, 210 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<node115_exchange_row_collectors::Placed>>` | `0x23025c0` | drop_in_place::<Vec<T2>> (codegen-unit copy 2) (RE-010-i3919-exchange-relocations-wave2) | different body: 227 bytes built, 210 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 117 bytes built, 142 in the node |
| `<alloc::vec::into_iter::IntoIter<node115_exchange_row_collectors::Request> as core::iter::` | `0x2702ec0` | same compiled body as node115-abci-begin-spot-5864060, but 1 of 5 callee/data re (RE-001-node115-exact-copy-registration) | different body: 262 bytes built, 402 in the node |
| `<alloc::vec::into_iter::IntoIter<node115_exchange_row_collectors::Request> as core::iter::` | `0x2705070` | Batched row requests, IntoIter::fold (RE-007-node115-row-requests) | different body: 262 bytes built, 523 in the node |
| `<&mut node115_exchange_row_collectors::slice::first::{closure#0} as core::ops::function::F` | `0x2dd34f0` | nothing | different body: 2621 bytes built, 2742 in the node |
| `<&mut node115_exchange_row_collectors::slice::first::{closure#0} as core::ops::function::F` | `0x2dd4530` | nothing | different body: 2621 bytes built, 2514 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-exchange-row-collectors/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-exchange-row-collectors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
