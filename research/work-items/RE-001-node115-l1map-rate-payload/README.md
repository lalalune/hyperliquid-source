# RE-001 #3906: Rate vote of a validator and L1Map::insert with an optional vector

- Component: action-dispatch, foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `404a61275f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,924 bytes, 2,774 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3c122f0` | 1,292 | main | `Validator rate vote: range check (error 0x155) and L1Map store of rate and time by user` |
| `0x3cd82a0` | 1,632 | main | `L1Map::insert, 8-byte key to an optional vector of 24-byte elements and a word` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Two functions that store into the hybrid map of base/src/l1_map (sorted ring up to 64 rows, B-tree above, back to a ring below 32 rows).

Observed in the node code

- 0x3c122f0 stores the rate vote of a validator (action-dispatch: all three callers are instances of `Exchange::set_rate`; the map code is inlined into it). RDI is the result (112 bytes; tag 0x1a2 means success), RSI the record whose map starts at +0x10, RDX a
  12-byte time, RCX a 20-byte user, XMM0 the rate. It returns error 0x155 when the rate is a NaN, infinite, negative or above 1.0; negative zero passes the
  test. Then it stores {rate, time} under the user and drops the previous value. Rows are 0x30 bytes, the value is at +0x18. The size checks, the
  tree search and the replacement of a found value are part of this function; the ring search 0x4559e70, the ring insert 0x4547f60 and the tree insert 0x37080e0 are calls. It is called through the GOT from 0x2befe20, 0x54cc950 and 0x54ccc20 (validator dispatch, see
  RE-010-node115-validator-dispatch and RE-010-i3924-validator-stream-inner).
- 0x3cd82a0 is `insert` for an 8-byte key and a 32-byte value: an optional vector of 24-byte elements and a word. Rows are 0x28 bytes. "No previous value" is the
  word (1 << 63) + 1 at +0, one above the niche of the absent vector. Its only direct caller is 0x38bc000.
- On three unwind paths 0x3cd82a0 calls the cleanup of the value (0x3d11230, 34 bytes) instead of containing it. The only other reference to that cleanup is the vtable
  at 0x6478038 (size 0x20, alignment 8, two methods 0x45137f0 and 0x450e0e0).

What the source had to say for equal bytes

- 0x3c122f0: the time is copied as one 12-byte value. With its words taken apart they are read before the search. The error type needs one variant whose payload starts at
  +2; otherwise rustc widens the tag to the alignment of the largest payload.
- 0x3cd82a0: a second owner of the value's cleanup in the codegen unit of the map. The harness turns the value into an object of a two-method trait in a
  method of the same map type; without it the three calls become one inlined copy (1,607 bytes instead of 1,632).

Inferred: all names. The error variants other than 0x155 are placeholders that fix size and tags. The value type of 0x3cd82a0 is the one of RE-001-event-promote-388ce10.

Build devices: one library crate per function; 16 units for the first (equal at 8, 10, 16 and 20 of the five counts tried) and 20 for the second (equal at 7, 10, 14, 18, 20 and
24 of fifteen); `#[inline(always)]` on `insert` and `entry` in the first crate; the trait `Visit`; `#[repr(C)]` on the record; stand-in types. The map text is `shared/borrow` of
RE-001-node115-l1map-insert-rows.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 18 referenced symbols: 11 equal body; 2 same length; 2 different body; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloc::collections::btree::map::BTreeMap<K,V> as core::iter::traits::collect::FromIterato` | `0x38955c0` | foundation BTreeMap::from_iter [FDE twin of; relocation destinations unverified] (RE-001-node115-foundation-fde-twins) | same length, 1 fixed bytes differ |
| `alloc::collections::btree::map::IntoIter<K,V,A>::dying_next` | `0x39077c0` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 958 bytes built, 938 in the node |
| `alloc::collections::btree::map::IntoIter<K,V,A>::dying_next` | `0x3904b80` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 770 fixed bytes differ |
| `<alloc::vec::Vec<T> as alloc::vec::spec_from_iter::SpecFromIter<T,I>>::from_iter` | `0x3daeee0` | alloc (rustc-1.95.0-sysroot) Vec<(K,V)>::from_iter(btree_map::IntoIter<K,V>) for (RE-002-node115-alloc-ring-row-units) | different body: 705 bytes built, 753 in the node |

Panic locations in first-party files: the node names `base/src/l1_map/entry.rs:64:17`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-l1map-rate-payload/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-l1map-rate-payload/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
