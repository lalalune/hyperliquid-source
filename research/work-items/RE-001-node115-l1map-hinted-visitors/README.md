# MessagePack readers of L1Map<CSigner, UniqueKeyState> and L1Map<OutcomeDeployer, DeployerState>, second copies

- Component: foundation; dependencies: none. Issues: #3906.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `7c525d4c26`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (3,506 bytes, 3,316 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5974df0` | 1,102 | main | `<<state_map_b::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<alt_state_decode::CSigner, alt_state_decode::UniqueKeyState<(), alt` |
| `0x597c960` | 1,370 | main | `<<state_map_b::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<alt_state_decode::mine::OutcomeDeployer, alt_state_decode::exch::De` |
| `0x5993830` | 1,034 | main | `<<state_map_b::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<alt_state_decode::mine::OutcomeDeployer, alt_state_decode::exch::De` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

Observed: the three functions are the MessagePack readers of two L1Map values in the address range 0x5970000..0x59d0000, where each reader of an earlier range occurs again. They differ from the matched earlier copies 0x3758710, 0x27ad260 and 0x27d0310 in the start: the row vector is allocated by code that keeps the length hint in a register, so a register known to be zero is stored where the earlier copies store the constant 0. The key and value readers they call are registered functions.
Inferred: the type names. They come from RE-001-node115-foundation-l1-map-serde-visitors, whose library crates `l` (types) and `m2` (map with a separate preallocation helper) this harness uses unchanged.
Build device: the helper that turns the length hint into an empty vector sits in another module than the visitor and the unit count is 64, so that the helper is inlined only after the import between units. A larger version of this harness with 109 row types gave the same three bodies at 8, 16, 32, 48, 64, 96, 128 and 256 units; the committed version was built only at 64. The unit count says nothing about the build of the node.
Not claimed: the target of a call or data reference beyond the recorded bindings, and the callers.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 21 referenced symbols: 14 equal body; 3 different body; 2 not compiled by this harness; 1 same length; 1 static or table. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x4b2a3c0` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-vote-trackers) | different body: 6362 bytes built, 4851 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x49f2b50` | MessagePack action reader family (RE-002-node115-elf-rmp-action-readers) | different body: 8884 bytes built, 8889 in the node |
| `<state_map_b::map::L1Map<alt_state_decode::CSigner, alt_state_decode::UniqueKeyState<(), a` | `0x4db2220` | foundation L1Map::from_unique_rows for an L1Map row layout [stand-in types] (RE-001-node115-alt-l1map-library) | different body: 474 bytes built, 469 in the node |
| `<state_map_b::map::L1Map<alt_state_decode::mine::OutcomeDeployer, alt_state_decode::exch::` | `0x4db0fc0` | L1Map from_unique_rows for a row layout read from the node [stand-in types] (RE-002-node115-alloc-p03-row-layouts) | same length, 146 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-l1map-hinted-visitors/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-l1map-hinted-visitors/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
