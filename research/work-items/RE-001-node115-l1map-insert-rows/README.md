# RE-001 #3906: Seven L1Map insert and entry instances and one ring collection

- Component: foundation; dependencies: rust-alloc. Issues: #3906, #11390.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `0ac8c69ca9`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 8 complete functions of the node (12,173 bytes, 11,640 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2dbff30` | 1,954 | main | `L1Map::insert, 20-byte key and owned string (layout witness)` |
| `0x2eedb70` | 1,152 | main | `L1Map::insert, 8-byte key and three words (layout witness)` |
| `0x3cd9ee0` | 1,675 | main | `L1Map::insert, 32-byte hash to governance proposal, private copy of the staking code` |
| `0x3cda570` | 2,075 | main | `L1Map::insert, precompile input (bytes, gas) to precompile result` |
| `0x3ce1b50` | 2,175 | main | `L1Map::insert, string to outcome template` |
| `0x4dc5680` | 1,099 | main | `L1Map::entry, 20-byte key and 112-byte value that owns 144-byte rows (layout witness)` |
| `0x4dd8960` | 1,361 | main | `L1Map::insert, 20-byte key and 36-byte value with a flag at +0xc (layout witness)` |
| `0x5ba49a0` | 682 | main | `Vec::from_iter over a ring iterator of (precompile input, result) rows of 88 bytes` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

`insert` and `entry` of the hybrid map in base/src/l1_map (sorted ring up to 64 rows, B-tree above, back to a ring below 32 rows), one instance per
row type, and the ring-to-vector collection of one of them.

Observed in the node code

| Function | Row stride | Key | Value | `None` of the returned old value | Callers |
|---|---|---|---|---|---|
| 0x2dbff30 | 0x30 | 20 bytes | owned buffer {capacity, pointer, length}, freed with alignment 1 | capacity word 1 << 63 | 0x2c76380 (display names) |
| 0x2eedb70 | 0x20 | 8 bytes | three words | leading word 0 | 0x2f0fee0 |
| 0x3cd9ee0 | 0xa0 | 32 bytes | 128 bytes with cleanup 0x3d0ea20 / 0x3f3df20 | word 1 << 63 at +0 | 0x3c33520, 0x3c348b0 (staking prune and propose) |
| 0x3cda570 | 0x58 | `bytes::Bytes` and a word | 48-byte enum; tag 0 owns a `Bytes` at +0x10 | tag 4 | 0x3bca9b0, 0x3ee7120 |
| 0x3ce1b50 | 0x98 | owned string | 128 bytes with cleanup 0x3d10f50 / 0x3f41380 | word 1 << 63 at +0 | 0x448d7b0, 0x448ec10 |
| 0x4dd8960 | 0x38 | 20 bytes | 36 bytes at +0x14, so its alignment is at most 4 | byte 2 at +0xc of the value | the four `validator_l1_status` wrappers 0x553a870, 0x554ea60, 0x58c1540, 0x58c1690 |
| 0x4dc5680 (`entry`) | 0x88 | 20 bytes | 112 bytes; a vector of 0x90-byte rows with a string at +0x20 | - | 0x50fc360, 0x50fd0e0, 0x50fde50, 0x50feba0 |

- 0x5ba49a0 collects the 0x58-byte rows of 0x3cda570 from a ring into a vector; its only caller 0x51559a0 is the second copy of that map's
  ring-to-tree conversion.
- Every instance demotes a tree below 0x20 rows before the lookup and promotes a ring of 0x40 rows or more only when the key is absent. All
  bounds checks report base/src/l1_map/entry.rs:64:17. The instances with an owned value have two of them, one for the row that was found and one
  for the row just inserted.
- 0x3cd9ee0 does not return the address of its result in RAX: it is private to its codegen unit and called directly only. The harness has the
  same when `insert` is reached through two methods of the same map type and its address is never taken. The other instances return the address.
- 0x3cd9ee0 and 0x3ce1b50 call two copies of the value's cleanup: one of their own unit and one that came with the inlined replacement of an
  occupied entry's value from another unit.

What the build had to look like

- The inlining and the order of the copies follow the partition into codegen units, so each row type is a library crate of its own with its own unit
  count: 20 for five of them, 16 for 0x4dd8960 (the key is copied in two 8-byte halves only at 10, 14 and 16 units), 6 for 0x2eedb70. 0x4dc5680 is equal
  at each of the ten counts tried between 4 and 24.
- `shared/borrow` is the map of RE-001-node115-foundation-l1map-insert-calls with the borrow after a vacant insert as in RE-001-foundation-insert-2dc2a60.
  Six of the seven map functions come from this one text. 0x2eedb70 was equal only with `shared/closure`, the text of RE-001-node115-alt-l1map-insert. A
  search over five spellings of the map and eleven unit counts gave these; which text the node has is open.

Inferred: all names. The proposal, template and precompile row types are those of the packets RE-001-event-promote-388ce10, RE-008-alt-oracle-hip3-template and
RE-001-precompile-promote-3881700; they agree here in size, niche, key comparison and cleanup. The other types fix size, alignment and niche only.

Three further instances of the same family (0x4dd4f80, 0x4dda030, 0x4ddab60) were equal in this harness too; RE-001-node115-foundation-l1map-address-inserts
registered them first, so they are not repeated here.

Build devices: one library crate per row type, unit counts per crate, two spellings of the map, two callers for 0x3cd9ee0, stand-in value types.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 58 referenced symbols: 42 equal body; 7 different body; 5 same length; 2 not compiled by this harness; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::BTreeMap<[u8; 20], row_item_entry::V112> as core::iter::t` | `0x51586d0` | alloc BTreeMap::from_iter: tree construction for 112-byte values (RE-001-i3929-tree-string112) | different body: 415 bytes built, 416 in the node |
| `<alloc::collections::vec_deque::VecDeque<([u8; 20], row_item_entry::V112)> as core::ops::d` | `0x585ba80` | VecDeque::drop for filtered rows (RE-009-abci-filtered-storage) | same length, 2 fixed bytes differ |
| `<alloc::collections::btree::map::IntoIter<[u8; 20], row_item_entry::V112> as core::ops::dr` | `0x5255d70` | filtered iterator cleanup model, original type unknown (_ZN99_$LT$alloc..collect (RE-009-i3923-filtered-iter-drop) | same length, 1 fixed bytes differ |
| `<alloc::collections::btree::map::BTreeMap<K,V> as core::iter::traits::collect::FromIterato` | `0x388c290` | <alloc::collections::btree::map::BTreeMap<state::Hash, state::Proposal> as core: (RE-001-event-promote-388ce10) | different body: 487 bytes built, 435 in the node |
| `core::ptr::drop_in_place<row_proposal::Proposal>` | `0x3d0ea20` | core::ptr::drop_in_place, type not identified: 4 of 4 references agree (RE-002-node115-harness-rematch-05) | different body: 95 bytes built, 219 in the node |
| `core::ptr::drop_in_place<row_proposal::Proposal>` | `0x3f3df20` | core::ptr::drop_in_place, type not identified: 4 of 4 references agree (RE-002-node115-harness-rematch-05) | different body: 95 bytes built, 219 in the node |
| `core::ptr::drop_in_place<row_template::Template>` | `0x3f41380` | core::ptr::drop_in_place::<alt_state_decode::oracle_hip3::Template> (RE-008-alt-oracle-hip3-template) | same length, 210 fixed bytes differ |
| `alloc::collections::btree::map::IntoIter<K,V,A>::dying_next` | `0x24432e0` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 770 fixed bytes differ |
| `alloc::collections::btree::map::IntoIter<K,V,A>::dying_next` | `0x51e3660` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 770 fixed bytes differ |
| `<alloc::collections::vec_deque::VecDeque<T,A> as core::ops::drop::Drop>::drop` | `0x458eed0` | alloc (rustc-1.95.0-sysroot) drop for an L1Map row layout [stand-in types] (RE-001-node115-alt-l1map-library) | different body: 533 bytes built, 281 in the node |
| `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T,I>>::from_iter` | `0x2381be0` | <alloc::vec::Vec<(l1map_rows_probe::Bytes<20>, alloc::vec::Vec<u8>)> as alloc::v (RE-001-node115-alt-l1map-rows-units) | different body: 705 bytes built, 781 in the node |
| `<alloc::collections::btree::map::BTreeMap<K,V,A> as core::ops::drop::Drop>::drop` | `0x3931ce0` | alloc::collections::btree::map::BTreeMap::drop (RE-002-node115-hashbrown-tree-drops-qualified) | different body: 298 bytes built, 201 in the node |

Panic locations in first-party files: the node names `base/src/l1_map/entry.rs:64:17`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-l1map-insert-rows/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-l1map-insert-rows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
