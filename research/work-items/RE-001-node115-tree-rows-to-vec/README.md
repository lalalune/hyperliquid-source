# BTreeMap of 88-byte per-user rows collected into a vector (0x5b740b0, 0x5ba5650)

- Component: foundation; dependencies: rust-alloc. Issues: #11390 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `ad2ace3c5a`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,566 bytes, 1,444 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5b740b0` | 783 | main | `<alloc::vec::Vec<([u8; 20], node115_tree_rows_to_vec::UserRow)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<([u8; 20], node115_tree_rows_` |
| `0x5ba5650` | 783 | main | `<alloc::vec::Vec<([u8; 20], node115_tree_rows_to_vec::UserRow)> as alloc::vec::spec_from_iter_nested::SpecFromIterNested<([u8; 20], node115_tree_rows_` |

Builds: `main` is `harness/Cargo.toml`, 4 units.

`0x5b740b0` and `0x5ba5650` (783 bytes each) are two copies of `Vec<([u8; 20], V)>::from_iter(BTreeMap::into_iter())` of rustc 1.95.0's standard library. Known callers of the first are the per-user map code of the order book (`0x4dc5eb0`, `0x4ddc580`, `0x4de1240`), which moves the rows of a small tree back into a ring.

Observed in the node:

- The capacity comes from the length of the map (iterator +0x40), the row stride is 0x70, the 20-byte key is at +0 and the value at +0x18 of the row.
- The value has 88 bytes; its first word has the niche of a vector capacity (`neg; jo` tests `i64::MIN`).
- The value's drop (`0x51c7930` for the first copy) frees a buffer of 8-byte elements at +0 and drops further fields at +0x20 and +0x40.

Inferred: the value is modelled as `{ VecDeque<u64>, ring-or-tree map, BTreeMap }`; the element types of the two maps are examples and do not enter these bytes.

Build devices: 4 codegen units; the address of the row's drop glue is taken once, so that the glue stays a call and the iterator's own drop is inlined on the normal path.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 7 equal body; 4 different body; 1 same length; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<([u8; 20], node115_tree_rows_to_vec::UserRow)>>` | `0x5b0fae0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr87drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-collections-peer-relocations) | different body: 92 bytes built, 172 in the node |
| `core::ptr::drop_in_place::<alloc::vec::Vec<([u8; 20], node115_tree_rows_to_vec::UserRow)>>` | `0x5b0fb90` | core (rustc-1.95.0-sysroot) _ZN4core3ptr87drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-hashbrown-wave20-glue-link) | different body: 92 bytes built, 172 in the node |
| `core::ptr::drop_in_place::<node115_tree_rows_to_vec::UserRow>` | `0x51c7930` | core::ptr::drop_in_place, type not identified: 6 of 7 references agree, 1 differ (RE-002-node115-harness-rematch-05) | different body: 124 bytes built, 112 in the node |
| `core::ptr::drop_in_place::<node115_tree_rows_to_vec::UserRow>` | `0x51c79a0` | core::ptr::drop_in_place, type not identified: 6 of 7 references agree, 1 differ (RE-002-node115-harness-rematch-05) | different body: 124 bytes built, 112 in the node |
| `<alloc::collections::btree::map::IntoIter<[u8; 20], node115_tree_rows_to_vec::UserRow>>::d` | `0x51e27a0` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 771 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-tree-rows-to-vec/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-tree-rows-to-vec/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
