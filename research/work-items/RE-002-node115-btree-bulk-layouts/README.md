# BTreeMap bulk_push for 20-byte keys with 168-byte set, vector and ring-or-tree rows

- Component: foundation; dependencies: rust-alloc. Issues: #11390.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `9c92649f65`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (8,302 bytes, 7,928 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x35747a0` | 4,151 | main-u8 | `<alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Owned,` |
| `0x357d4d0` | 4,151 | main-u8 | `<alloc::collections::btree::node::NodeRef<alloc::collections::btree::node::marker::Owned,` |

Builds: `main-u8` is `harness/Cargo.toml`, 8 units.

`0x35747a0` and `0x357d4d0` (4,151 bytes each) are two instances of
`NodeRef<Owned, K, V, LeafOrInternal>::bulk_push` over `DedupSortedIter<K, V, vec::IntoIter<(K, V)>>`, the loop with
which `BTreeMap::from_iter` appends sorted rows on the right edge and repairs the right border afterwards.

Observed in the node code

- Keys are 20 bytes and are compared as two 64-bit words and one 32-bit word for the duplicate test.
- The value is dropped by `0x34aea80` and `0x34ae9b0` (207 bytes each). It holds a `BTreeSet` of 8-byte keys (dropped
  by `0x392f8e0`), a vector of 8-byte words followed by one word, and a map with `u64` keys that is either a ring
  buffer or a tree. The ring capacity carries the tag.
- The rows of that inner map are an enum of two structs with the same fields. Its tag lies in the niche of the first
  field, so the second struct starts eight bytes later.
- Both instances call the same `IntoIter<u64, Row>::dying_next` at `0x390c470`; the drops of the row, of the vector
  iterator and of the dedup iterator are separate copies for each instance.

Inferred: the names `Record`, `Row`, `Body`, `Words`, `Small` and all plain-data fields. They only fix sizes, offsets and
niches. The first-party type behind the value is not identified here.

Build devices: 8 codegen units, `tikv-jemallocator` as global allocator, and further owners of the same maps
(`owners!`: drop, by-value walk and load of twelve layouts). The owners keep `bulk_push`, `dying_next` and the drops
apart as functions and make the crate large enough for rustc to keep the library modules in units of their own. With
only the two loaders in the crate `dying_next` is inlined at every unit count that was tried (1, 2, 4, 8, 16).

The compiled bodies of all ten callees with type parameters (`0x392f8e0`, `0x390c470`, `0x34aea80`, `0x34ae9b0`,
`0x36d1c70`, `0x36d1c00`, `0x3d65fa0`, `0x3d65610`, `0x34a9170`, `0x34a9110`) equal the node outside relocation fields
in the same build. They are registered elsewhere already and get no window here.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 19 referenced symbols: 12 equal body; 2 different body; 2 not compiled by this harness; 2 import; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<node115_btree_bulk_layouts::Small<u64, node115_btree_bulk_layou` | `0x36d1c00` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-peer-relocations) | different body: 78 bytes built, 108 in the node |
| `core::ptr::drop_in_place::<node115_btree_bulk_layouts::Small<u64, node115_btree_bulk_layou` | `0x36d1c70` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-peer-relocations) | different body: 78 bytes built, 108 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-btree-bulk-layouts/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-btree-bulk-layouts/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
