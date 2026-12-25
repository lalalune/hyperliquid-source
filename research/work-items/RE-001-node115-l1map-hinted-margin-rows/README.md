# MessagePack reader of the margin table map, second copy

- Component: foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7108365b3c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,134 bytes, 1,069 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x596f890` | 1,134 | main | `L1Map<MarginTableId, MarginTable> MessagePack visit_map, second copy, length-hint helper` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Observed: 0x596f890 is a `visit_map` that rmp-serde calls (0x496c5e0). It allocates at most 1 MiB for the rows (malloc through a slot), reads each key through 0x47a8990 as a newtype with the name `MarginTableId`, each value through 0x4b79c70 (the known decoder of the serde form of a margin table) and converts the value through 0x3896d80, which it reaches through a slot of the global offset table. When the vector is full it grows through `RawVec::grow_one` 0x43bc2f0, also called through a slot; the row is then stored inline. The rows go to `from_unique_rows` 0x4dbb260; its `None` gives the error "duplicate key". The landing pad of `grow_one` drops the row that could not be added.
The first copy 0x37426b0 (1,143 bytes, RE-001-node115-foundation-margin-table-rows) has the same calls. For a zero length hint it clears the capacity register (`xor r14d, r14d` at +0x62) before it stores it; here the clamped length hint in `r14` is stored directly, as at the start of the four readers of RE-001-node115-l1map-hinted-optional-rows.
Inferred: the names `MarginTable` and `take_table`. `MarginTableId` and the field names of the serde form are strings in the node.
Harness: crate `t` holds the record and its conversion, adapted from RE-001-node115-foundation-margin-table-rows (this project), and one function that appends a row. The key type is in crate `family_b`, a copy of `l` of RE-005-i3912-l1map-rmp-visitors-2 (with its integer crate `u`); the map is crate `state_map_b`, a copy of `m2` of RE-001-node115-foundation-l1-map-serde-visitors. Both are copied unchanged into this harness and all other crates come from crates.io, so that the build does not depend on the path of the checkout. In `state_map_b` the helper that turns the length hint into an empty vector sits in another module than the visitor.
Build devices: `#[inline(never)]` on the conversion, and the function `append` in crate `t`. `RawVec::grow_one` is never inlined, so its instance for the row type is taken from the first crate that uses it; with `append` that is crate `t`, and the reader calls it through a slot as the node does. 16 codegen units (the default of cargo). In an earlier sweep the body was also equal at 14 and 32 units, not at 1, 2, 3, 4, 5, 6, 7, 8 and 12; the unit count is a build device and says nothing about the node.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the callers.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 14 referenced symbols: 7 equal body; 3 different body; 2 not compiled by this harness; 1 same length; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<ma` | `0x4b79c70` | MessagePack action reader of MarginTableSerde family (RE-002-node115-elf-rmp-action-readers) | different body: 6739 bytes built, 6813 in the node |
| `core::ptr::drop_in_place::<(family_b::votes::MarginTableId, margin_rows::margin::MarginTab` | `0x5948670` | core (rustc 1.95.0) core::ptr::drop_in_place<(u64,S3<alloc::vec::Vec<u8>,L1<[u64 (RE-002-node115-rust-core-p02-state-drops) | same length, 31 fixed bytes differ |
| `<state_map_b::map::L1Map<family_b::votes::MarginTableId, margin_rows::margin::MarginTable>` | `0x4dbb260` | foundation L1Map::from_unique_rows for an L1Map row layout [stand-in types] (RE-001-node115-alt-l1map-library) | different body: 441 bytes built, 442 in the node |
| `margin_rows::margin::MarginTable::take_table` | `0x3896d80` | MarginTableSerde conversion for ten readers (RE-001-node115-l1-margin-closure) | different body: 733 bytes built, 315 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-l1map-hinted-margin-rows/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-l1map-hinted-margin-rows/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
