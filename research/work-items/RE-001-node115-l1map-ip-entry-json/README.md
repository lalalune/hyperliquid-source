# JSON reader of the peer firewall map, second copy

- Component: foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `19d5a441b3`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (573 bytes, 527 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x596ceb0` | 573 | main | `L1Map<Ipv4Addr, FirewallEntry> JSON visit_map over StrRead, row growth through a slot` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Observed: 0x596ceb0 is a `visit_map` over `serde_json`'s `MapAccess<StrRead>`. Its one caller is 0x4d9d3b0 (RE-001-node115-l1map-json-readers), the `L1Map::deserialize` that the reader of the peer firewall list calls. It starts with an empty vector, without a length hint. Each key comes from 0x525c7d0 as four bytes, each value from 0x525c9b0 as 32 bytes: a capacity, a pointer and a length, then a flag. A row has 40 bytes. The vector grows through 0x5962770 (`RawVec::grow_one`), which is called through a slot. On an error the rows are dropped one by one, then the buffer is freed. At the end the rows go to `from_unique_rows` 0x4daca80; its `None` gives the error "duplicate key" through 0x4fb4000.
The first copy 0x27aed00 (541 bytes, RE-001-node115-foundation-l1-map-serde-visitors) reads the row pointer again for every row. Here the pointer stays in a stack slot and is only read again after a growth.
Inferred: all type and field names. `FirewallEntry` (a name and a flag) is the model of RE-001-node115-firewall-ext-27e5f40.
Harness: the types and the reads are those of RE-001-node115-l1map-json-readers (this project), the map is an unchanged copy (`harness/state_map`) of crate `m` of RE-001-node115-foundation-l1-map-serde-visitors, so that the packet does not depend on the path of another one. The readers are compiled as a library (`harness/r`) with a small driver. In a library the vector growth is a shared generic that is called through a slot, as in the node; the same source compiled as the executable calls it directly, and that one call was the only difference.
Build devices: the library crate, 7 codegen units for it, a second reader of each of the four maps, and one filler function (`fill.rs`). A search over optional code and unit counts found them. They say nothing about the units or the calls of the node.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the callers.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 8 referenced symbols: 6 equal body; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-l1map-ip-entry-json/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-l1map-ip-entry-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
