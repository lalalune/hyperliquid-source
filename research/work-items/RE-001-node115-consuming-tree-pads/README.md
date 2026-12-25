# Row collectors over consuming B-tree and ring iterators, ten instances

- Component: foundation; dependencies: rust-alloc. Issues: #3906, #11390.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b0e9ac3c14`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 10 complete functions of the node (8,172 bytes, 7,563 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x235adf0` | 647 | checked | `Vec::from_iter over checked (u64, bool) rows of an owned L1Map iterator` |
| `0x2361a00` | 724 | checked | `Vec::from_iter(btree_map::IntoIter): string key, 112-byte value with a vector of 144-byte rows` |
| `0x237a1c0` | 825 | checked | `Vec::from_iter(btree_map::IntoIter): 20-byte key, 184-byte value` |
| `0x237ddd0` | 870 | checked | `Vec::from_iter(btree_map::IntoIter): 64-byte key, 72-byte value` |
| `0x2383a90` | 792 | checked | `Vec::from_iter(btree_map::IntoIter): 8-byte key, 160-byte value` |
| `0x3db01e0` | 722 | oracle | `Vec::from_iter(btree_map::IntoIter): 8-byte key, 72-byte value` |
| `0x3dcda40` | 1,164 | named | `Vec::from_iter(vec_deque::IntoIter): 56-byte rows that own a string` |
| `0x3dcfb50` | 1,104 | oracle | `Vec::from_iter(vec_deque::IntoIter): 72-byte rows with a hybrid map` |
| `0x5b908b0` | 662 | oracle | `Vec::from_iter(btree_map::IntoIter): 4-byte key, vector of 16-byte elements` |
| `0x5b9ed90` | 662 | oracle | `Vec::from_iter(btree_map::IntoIter): 4-byte key, vector of 16-byte elements (second copy)` |

Builds: `checked` is `harness/Cargo.toml`, 5 units, flags `['--cfg=c3', '--cfg=c9', '--cfg=g2', '--cfg=q4', '--cfg=q5', '--cfg=q6', '--cfg=q7', '--cfg=f0', '--cfg=f1', '--cfg=f5']`; `named` is `harness/Cargo.toml`, 4 units, flags `['--cfg=q3', '--cfg=q4', '--cfg=q5', '--cfg=f0', '--cfg=f3', '--cfg=f5']`; `oracle` is `harness/Cargo.toml`, 4 units, flags `['--cfg=c9', '--cfg=q2', '--cfg=q4', '--cfg=q5', '--cfg=q6', '--cfg=f0', '--cfg=f3']`.

Ten instances of `Vec::from_iter` (alloc of rustc 1.95.0) that hybrid maps use when a tree goes back to a ring or a ring becomes a tree.

Observed in the node code

- Tree iterator, two copies of 72 bytes on the stack, `dying_next` in a loop. A row ends the loop early when its value is the `None` pattern: tag 2 for the 72-byte
  values of 0x3db01e0 and 0x237ddd0, tag 3 for the 184-byte value of 0x237a1c0, (1 << 63) + 1 for the 160-byte value of 0x2383a90, 1 << 63 for 0x2361a00, 0x5b908b0 and 0x5b9ed90.
- Row sizes: 0x50 (0x3db01e0), 0x88 (0x237ddd0 and 0x2361a00), 0xd0 (0x237a1c0), 0xa8 (0x2383a90), 0x20 (0x5b908b0, 0x5b9ed90). In the leaves of 0x2361a00 the 112-byte values stand at +0
  and the 24-byte keys at +0x4d8; the cleanup 0x2483a80 frees the key first, then a vector of 0x90-byte rows with a string at +0x20.
- 0x235adf0 takes an owned iterator of a (u64, bool) map (tag 2 = ring) through the checked step 0x2707850, starts with room for four rows and grows by one.
- Ring iterator: 0x3dcda40 copies 0x38-byte rows and frees one string in each row left over, 0x3dcfb50 copies 0x48-byte rows and drops the rest through 0x4532720.
- The callers are L1Map functions (0x2dc9ca0, 0x3cdba10, 0x3ceb5a0, 0x2db8950, 0x2dbc240, 0x2cfa800, 0x4dc2420, 0x2cfda80) and `BTreeMap::from_iter` (0x3889fa0, 0x38933f0).

What decided the match: the types were clear from the main path; matched relatives of other row types differ only in the landing pads. There the first pad (allocation or first
step fails) holds the inlined cleanup of the source iterator in 0x237a1c0, 0x237ddd0, 0x2383a90 and 0x235adf0, and a call in the others. That depends on which other users of
the same cleanup share its codegen unit.

Inferred: all names and field types. The types are stand-ins with the size, the free tag and the kind of cleanup that the code shows. A destructor that the node calls is
modelled as an `inline(never)` function that may unwind.

Build devices: three builds of one crate with 4 or 5 codegen units; extra users of the checked iterator (`c3`, `c9`), of the ring iterator (`q2` to `q7`), of a slice filter (`g2`) and
filler functions (`f0`, `f1`, `f3`, `f5`) behind `--cfg` names, found by a search over such sets and unit counts; the global allocator in a crate of its own. They say nothing about
the node's own calls. The harness also compiles a collector of 96-byte ring rows (`Stakes`), a near miss of the open function 0x236f6f0; it is not registered.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 42 referenced symbols: 24 equal body; 9 different body; 5 same length; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<([u8; 20], consuming_tree_pads::vault::Val)>>` | `0x2314a60` | core (rustc 1.95.0) drop_in_place::<Vec<T>>, element size 0xd0, align 8, out-of- (RE-001-node115-foundation-vec-drop-variants) | same length, 9 fixed bytes differ |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(alloc::string::String, consuming_tree_pads::it` | `0x23009a0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-imports-link) | same length, 1 fixed bytes differ |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(consuming_tree_pads::event::Key, consuming_tre` | `0x23072e0` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-001-node115-foundation-fde-twins) | different body: 198 bytes built, 100 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(u64, consuming_tree_pads::hist::Val)>>` | `0x3d85600` | core (rustc-1.95.0-sysroot) _ZN4core3ptr84drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-collections-peer-relocations) | same length, 9 fixed bytes differ |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(u64, consuming_tree_pads::maps::Val)>>` | `0x22f9590` | core (rustc 1.95.0) drop_in_place::<Vec<T>>, element size 0xa8, align 8, out-of- (RE-001-node115-foundation-vec-drop-variants) | same length, 9 fixed bytes differ |
| `core::ptr::drop_in_place::<alloc::vec::Vec<(u64, consuming_tree_pads::ring::Oracle)>>` | `0x3d8c280` | core (rustc-1.95.0-sysroot) _ZN4core3ptr82drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-hashbrown-wave20-glue-link) | different body: 100 bytes built, 94 in the node |
| `core::ptr::drop_in_place::<[(u64, consuming_tree_pads::ring::Oracle)]>` | `0x4532720` | drop_in_place of reference oracle row slice, nested L1Map layout (RE-001-node115-oracle-row-cleanup) | different body: 692 bytes built, 308 in the node |
| `<alloc::raw_vec::RawVecInner<_>>::reserve::do_reserve_and_handle::<alloc::alloc::Global>` | `0x231e050` | alloc (rustc-1.95.0-sysroot) _ZN5alloc7raw_vec20RawVecInner$LT$A$GT$7reserve21do (RE-002-node115-sort-reverse-link) | different body: 117 bytes built, 142 in the node |
| `<core::iter::adapters::GenericShunt<core::iter::adapters::map::Map<consuming_tree_pads::fl` | `0x2707850` | same compiled body as node115-i3924-checked-bool-shunt-next-4fea5c0, but 1 of 3  (RE-001-node115-exact-copy-registration) | different body: 228 bytes built, 220 in the node |
| `<consuming_tree_pads::hist::Val as core::ops::drop::Drop>::drop` | `0x38fc920` | core::ptr::drop_in_place, type not identified: 6 of 6 references agree (RE-001-i3906-foundation-relocations-wave5) | different body: 65 bytes built, 314 in the node |
| `<consuming_tree_pads::maps::Val as core::ops::drop::Drop>::drop` | `0x2437a70` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-peer-relocations) | different body: 65 bytes built, 362 in the node |
| `<consuming_tree_pads::event::Val as core::ops::drop::Drop>::drop` | `0x2430f50` | core::ptr::drop_in_place::<alt_state_decode::UniqueKeyState<alt_state_decode::Us (RE-008-alt-vote-trackers) | different body: 65 bytes built, 302 in the node |
| `<consuming_tree_pads::vault::Val as core::ops::drop::Drop>::drop` | `0x2436c90` | core::ptr::drop_in_place::<alt_state_decode::trackers::Vault> (RE-008-alt-spot-evm-outcome) | different body: 65 bytes built, 260 in the node |
| `<alloc::collections::btree::map::IntoIter<alloc::string::String, consuming_tree_pads::item` | `0x2483a80` | core::ptr::drop_in_place, type not identified: 3 of 3 references agree (RE-002-node115-harness-rematch-05) | same length, 1 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-consuming-tree-pads/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-consuming-tree-pads/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
