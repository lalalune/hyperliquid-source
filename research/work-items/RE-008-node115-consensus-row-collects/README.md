# Row collectors of the validator set and first contact times

- Component: consensus; dependencies: none. Issues: #3926.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `757c4dea01`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (2,609 bytes, 2,484 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x234c640` | 660 | main-u8 | `Consensus state: rows (address, value) from an owned address set, one value for all (0x234c640)` |
| `0x5a72360` | 536 | main-u8 | `Consensus: note the first contact time of a sender for a round (0x5a72360)` |
| `0x5acbdf0` | 930 | main-u8 | `Validator set: (3 * stake saturating, address) for the rows whose address is in a set (0x5acbdf0)` |
| `0x5acc6d0` | 483 | main-u8 | `Consensus: hashes zipped with their Arc rows into 40-byte rows (0x5acc6d0)` |

Builds: `main-u8` is `harness/Cargo.toml`, 8 units.

### What the functions do

* 0x234c640 (660 bytes, called from 0x2e1b6b0 in node/src/consensus/state.rs): consumes an ordered set of 20-byte addresses and collects rows of 32 bytes: the address and at +0x18 a word read through a captured reference, once per row.
* 0x5acc6d0 (483 bytes, called from 0x4fae2f0): `zip` of a slice of 32-byte values (copied) with an owned vector of `Arc`; rows of 40 bytes.
* 0x5acbdf0 (930 bytes, called from 0x595cb30 in node/src/consensus/validator_set.rs): walks (address, u64) rows, keeps those whose address is in a `BTreeSet` and collects (3 * value, address). The multiplication saturates at u64::MAX. It is a `filter_map`: with `filter` and `map` the frame is 32 bytes larger.
* 0x5a72360 (536 bytes, called from 0x2e098e0): reads the word at +0x48, the 20-byte sender at +0x50 and the u32 at +0x78 of a message; looks the word up in the ordered map at +0x108 of the state (ring rows of 56 bytes: u64 key and a 48-byte value); if the u32 at +0x2c of the value equals that of the message, it enters the sender with the current UTC time into the map at the start of that value, unless the sender is there already. The unused borrow of the new row still checks the ring index (panic at base/src/l1_map/entry.rs:64:17).

### Inferred

All names, and that the word at +0x48 is a round. The value of the `Arc` and the meaning of the captured word are unknown.

### Build devices

8 codegen units; `#[inline(never)]` on the compared functions and on `L1Map::entry`; stand-in types for the message, the state and the `Arc` content. `base/src/l1_map.rs` comes from RE-001-node115-alt-l1map-insert, with `insert_entry` no longer forced inline.

### Open

`Votes::missing` models 0x2383660 (403 bytes): three stores of the vector length differ, the build merges two of them. `unjailed` models 0x5b7fca0 (478 bytes): the build inlines the search that the node calls at 0x543ec80. Both are in the harness and not registered.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 17 referenced symbols: 8 equal body; 4 different body; 2 not compiled by this harness; 1 same length; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<alloc::vec::Vec<([u8; 32], alloc::sync::Arc<node115_consensus_r` | `0x5b0dd90` | core (rustc-1.95.0-sysroot) _ZN4core3ptr81drop_in_place$LT$alloc..vec..Vec$LT$hl (RE-002-node115-collections-peer-relocations) | different body: 259 bytes built, 256 in the node |
| `<alloc::collections::vec_deque::VecDeque<([u8; 20], chrono::datetime::DateTime<chrono::off` | `0x57ea050` | rustc 1.95.0 alloc::collections::vec_deque::VecDeque<T,A>::insert_mut (RE-002-node115-hashbrown-wave20-generics-link) | different body: 253 bytes built, 254 in the node |
| `<alloc::collections::btree::map::IntoIter<[u8; 20], alloc::collections::btree::set_val::Se` | `0x2447f90` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 766 fixed bytes differ |
| `<alloc::vec::into_iter::IntoIter<alloc::sync::Arc<node115_consensus_row_collects::rows::Bl` | `0x59d1000` | alloc (rustc-1.95.0-sysroot) _ZN86_$LT$alloc..vec..into_iter..IntoIter$LT$T$C$A$ (RE-002-node115-thinlto-external-slots-link) | different body: 95 bytes built, 208 in the node |
| `chrono::offset::utc::Utc::now` | `0x1629690` | chrono (0.4.38,0.4.41) _ZN6chrono6offset3utc3Utc3now17hc390f05eb5e8a662E (RE-002-node115-thinlto-constant-references) | different body: 264 bytes built, 261 in the node |

Panic locations in first-party files: the node names `base/src/l1_map/entry.rs:64:17`; the harness has its own file and line there.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-consensus-row-collects/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-consensus-row-collects/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
