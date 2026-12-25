# Collector of tree rows with 32-byte keys and 88-byte values

- Component: foundation; dependencies: rust-alloc. Issues: #3906, #11390.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a62db8fae4`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (899 bytes, 818 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x234cae0` | 899 | main | `<alloc::vec::Vec<([u8; 32], ring_row_pads::digest::Val)> as alloc::vec::spec_from_iter::SpecFromIter<([u8; 32], ring_row_pads::digest::Val), alloc::co` |

Builds: `main` is `harness/Cargo.toml`, 5 units, flags `['--cfg', 'a6', '--cfg', 'a9', '--cfg', 'c4', '--cfg', 'c6', '--cfg', 'g1', '--cfg', 'q6']`.

One more instance of the `Vec::from_iter` family of RE-001-node115-ring-row-collectors and RE-001-node115-consuming-tree-pads (alloc of rustc 1.95.0): `btree_map::IntoIter` into a vector.

Observed in the node code

- 0x234cae0 walks a tree with 32-byte keys at +0 and 88-byte values at +0x168. Rows are 0x78 bytes. The walk ends early when the word at +0x10 of a value is 1 << 63.
- A value has two plain words, then the 72-byte owner that 0x2438380 releases (the same cleanup as in 0x235c990, where the values are the owner alone).
- Callers: 0x2dcc970 (removal from a ring-or-tree map that goes back to a ring), 0x2e157c0 (two sites), 0x2e1a120.
- The landing pad for a failed first allocation holds the rest of the walk inline; the other two pads call 0x2481e80.

Inferred: all names and field types; they are stand-ins with the size, the free tag and the kind of cleanup that the code shows. The owner has an `inline(never)` destructor that may unwind in place of 0x2438380.

Build devices: the harness is that of RE-001-node115-ring-row-collectors with this value type; 5 units; its extra users of the same iterators and maps, filler functions behind the `--cfg` names in cases.json, its other row types, and the global allocator in a crate of its own. They say nothing about the node's own calls.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 10 referenced symbols: 5 equal body; 3 different body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<([u8; 32], ring_row_pads::digest::Val)>>` | `0x2303cb0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr87drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-001-i3906-foundation-relocations-wave5) | different body: 172 bytes built, 86 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 117 bytes built, 142 in the node |
| `<ring_row_pads::digest::Owner as core::ops::drop::Drop>::drop` | `0x2438380` | Rust drop_in_place for the shared 72-byte owner and vector (RE-001-node115-l1map-entries) | different body: 65 bytes built, 210 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-tree-digest-rows-to-vec/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-tree-digest-rows-to-vec/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
