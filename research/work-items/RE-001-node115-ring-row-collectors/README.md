# Row collectors of the call-result, batch and stake maps

- Component: foundation; dependencies: rust-alloc. Issues: #3906, #11390.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `67519f05fe`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (4,064 bytes, 3,864 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x235c990` | 854 | call | `Vec::from_iter(btree_map::IntoIter): 32-byte key, 72-byte value` |
| `0x235db60` | 1,681 | call | `Vec::from_iter(vec_deque::IntoIter): 88-byte rows of call input and reply` |
| `0x3dcd440` | 1,529 | reply | `Vec::from_iter(vec_deque::IntoIter): 88-byte rows of call input and reply (second instance)` |

Builds: `call` is `harness/Cargo.toml`, 5 units, flags `['--cfg=a6', '--cfg=a9', '--cfg=c4', '--cfg=c6', '--cfg=g1', '--cfg=q6']`; `reply` is `harness/Cargo.toml`, 3 units, flags `['--cfg=a6', '--cfg=a9', '--cfg=c4', '--cfg=c6', '--cfg=c8', '--cfg=f1', '--cfg=g1', '--cfg=q6']`.

More instances of the `Vec::from_iter` family of RE-001-node115-consuming-tree-pads (alloc of rustc 1.95.0), used when a hybrid map changes between ring and tree.

Observed in the node code

- 0x235db60 and 0x3dcd440 copy 0x58-byte rows out of a ring and drop the rows left over through 0x24abca0 and 0x452d3a0. These cleanups call entry +0x20 of a table at +0 with
  (+0x18, +8, +0x10), and the same again for a table at +0x38 when the word at +0x28 is 0. That is the cleanup of `bytes::Bytes` in the key, and in a value with two variants of which one owns bytes.
  The callers are `BTreeMap::from_iter` (0x239eff0, 0x3881700) for the precompile results (see RE-001-node115-l1map-insert-rows).
- The two bodies differ in the landing pads only: 0x235db60 holds the cleanup of the source ring inline, 0x3dcd440 calls it (0x3d890f0).
- 0x235c990 walks a tree with 32-byte keys at +0 and 72-byte values at +0x168 and ends early when the first word of a value is 1 << 63. Rows are 0x68 bytes. Four sites in three functions call it
  (0x2db2090, 0x2e157c0, 0x2e210f0). The cleanup 0x2438380 releases a shared pointer at +0x38 and a vector of 0x168-byte records.

Not solved: 0x236f6f0 (96-byte rows) is in the harness as `Stakes` and differs in the last landing pad only: the node reads the capacity of the source ring again after the
rows are dropped, the build keeps it in a register. It is not registered.

Inferred: all names and field types; they are stand-ins with the size, the free tag and the kind of cleanup that the code shows. The value of 0x235c990 has an `inline(never)`
destructor that may unwind in place of 0x2438380.

Build devices: 2 builds of one crate with different unit counts; extra users of the same iterators and maps and filler functions behind the `--cfg` names in cases.json, found by a
search over such sets and unit counts; two other row types; the global allocator in a crate of its own. They say nothing about the node's own calls.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 7 equal body; 4 different body; 2 same length; 2 not compiled by this harness; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<([u8; 32], ring_row_pads::digest::Val)>>` | `0x2300520` | rustc 1.95.0 _ZN4core3ptr116drop_in_place$LT$alloc..vec..Vec$LT$indexmap..Bucket (RE-002-node115-json-channel-cleanups-link) | different body: 172 bytes built, 86 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(ring_row_pads::ring::Input, ring_row_pads::rin` | `0x2301250` | core (rustc-1.95.0-sysroot) _ZN4core3ptr84drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-001-node115-foundation-fde-twins) | different body: 92 bytes built, 86 in the node |
| `core::ptr::drop_in_place::<[(ring_row_pads::ring::Input, ring_row_pads::ring::Reply)]>` | `0x24abca0` | Rust drop_in_place for callback slice (RE-002-node115-l1map-nested-drops) | same length, 4 fixed bytes differ |
| `core::ptr::drop_in_place::<[(ring_row_pads::ring::Input, ring_row_pads::ring::Reply)]>` | `0x452d3a0` | Rust drop_in_place for callback slice (RE-002-node115-l1map-nested-drops) | same length, 4 fixed bytes differ |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 117 bytes built, 142 in the node |
| `<ring_row_pads::digest::Val as core::ops::drop::Drop>::drop` | `0x2438380` | Rust drop_in_place for the shared 72-byte owner and vector (RE-001-node115-l1map-entries) | different body: 65 bytes built, 210 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-ring-row-collectors/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-ring-row-collectors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
