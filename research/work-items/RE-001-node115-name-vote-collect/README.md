# Collector of the length-checked vote names

- Component: foundation; dependencies: rust-alloc. Issues: #3906, #11390.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `71c9799195`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,761 bytes, 1,641 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x237d110` | 1,761 | main | `Vec::from_iter: length-checked (String, u8) rows of a hybrid map` |

Builds: `main` is `harness/Cargo.toml`, 6 units.

`Vec::from_iter` (alloc of rustc 1.95.0) over the rows of a consumed hybrid map with a string key and a one-byte value.

Observed in the node code

- 0x237d110 takes 32-byte rows from the step 0x294c420, which is registered in RE-010-i3919-exchange-vote-fold: it accepts keys of at most 100 bytes and writes an error (tag 0x158) through the
  pointer at +0x48 of the iterator otherwise. The first word of the step's result is (1 << 63) + 1 when the source has no more rows and 1 << 63 when a key was too long and the error was stored; both end the loop here.
- The source iterator is 72 bytes long: first word 2 = ring with 32-byte rows, otherwise a tree walked with 0x2441910. What is left in it is released inline on the normal path and in the first
  landing pad, and through 0x2308d40 in the pad of the loop.
- The first vector has room for four rows (0x80 bytes) and grows through 0x231e050 with alignment 8 and row size 0x20.
- The only caller is 0x2cfcf00, which sorts the rows and builds a hybrid map again.

Inferred: all names. The error type is a stand-in of 112 bytes whose cleanup may unwind.

Build devices: six codegen units; extra users of the same iterator and of `Vec` growth (`discard`, `checked_tree`, `push`, `more_words`); one filler function on the self type
`btree_map::IntoIter`; the global allocator in a crate of its own. `more_words` grows a vector of another element size: without it the compiler folds alignment and size into the growth helper and
the two instructions that load them are missing. At seven units the body has 1,378 bytes. These devices say nothing about the node's own calls.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 10 referenced symbols: 4 equal body; 2 different body; 2 not compiled by this harness; 1 same length; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 117 bytes built, 142 in the node |
| `<core::iter::adapters::map::Map<name_vote_collect::names::Rows, name_vote_collect::names::` | `0x294c420` | Map::try_fold with vote_global String key length check (RE-010-i3919-exchange-vote-fold) | different body: 544 bytes built, 551 in the node |
| `<alloc::collections::btree::map::IntoIter<name_vote_collect::names::Name, u8>>::dying_next` | `0x2441910` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 769 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-name-vote-collect/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-name-vote-collect/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
