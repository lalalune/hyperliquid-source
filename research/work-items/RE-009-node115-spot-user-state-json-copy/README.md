# Third pretty JSON writer of the spot user state

- Component: abci; dependencies: none. Issues: #3923, #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `bece982767`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,261 bytes, 1,118 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2759eb0` | 1,261 | main | `<spot_user_state_json::state::SpotUserState as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, ser` |

Builds: `main` is `harness/Cargo.toml`, 16 units.

`0x2759eb0` writes the spot state of one user as pretty JSON into a byte vector: `b` (balances per token), `D` (volumes per day) and `S` (volume sums), each left
out when it equals its default. It is the third copy of `0x4d78240` and `0x3bff710` (RE-002-node115-state-sequence-writers) and differs in the field `D`: the entry
is written in place and the map is written by a call of `0x2d56d70`, where the other copies call one entry function.

What decides this is the distance between the codegen units. ThinLTO imports a function into the unit of its caller only up to a size limit, and the limit shrinks
with every further step. When the volume type is compiled in the unit of the record, its map writer is one step away, is imported and makes the entry function so
large that it stays a call. When the volume type is in another unit, the map writer is a step further and stays a call, and the small entry is written in place.

Control: the harness reproduces both forms. With the record in a module of its own (as committed) the function equals `0x2759eb0`, at 8, 12 and 16 units. With the
part `m0`, which uses the definition beside the volume types, it equals `0x4d78240` and `0x3bff710`. The inference for the node is that the record and the volume
type are in different codegen units in the first of the three crates that write this state, and in the same one in the other two.

Observed: bytes, keys, offsets (`D` at +0x20, `S` at +0x40), the default tests, call targets, and the panic locations of serde_json 1.0.154. Inferred: names. The
types come from RE-002-node115-trading-state-encoders, whose modules are used from their place; `main.rs` is its `body.rs` with other roots.

Build device: `Shared`, a second record with the balance type, and the list of roots in `main`.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 16 referenced symbols: 10 equal body; 4 different body; 1 static or table; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<spot_user_state_json::l1_map::L1Map<spot_user_state_json::Token` | `0x26aa170` | Rust drop_in_place for L1Map (RE-002-node115-l1map-drop-layouts) | different body: 39 bytes built, 155 in the node |
| `<spot_user_state_json::book::ScaledAndRawVlm as serde_core::ser::Serialize>::serialize::<&` | `0x27586c0` | Serialize for ScaledAndRawVlm (trading state) (RE-002-i3929-p12-trading-state-rematch) | different body: 842 bytes built, 720 in the node |
| `<spot_user_state_json::l1_map::L1Map<spot_user_state_json::Token, spot_user_state_json::ex` | `0x2e3b590` | foundation L1Map<32B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1872 bytes built, 399 in the node |
| `<spot_user_state_json::l1_map::L1Map<spot_user_state_json::exch::Date, spot_user_state_jso` | `0x2e3aa40` | foundation L1Map<24B entry> PartialEq::eq at (RE-001-i3914-l1-map-eq-and-cmp-wave2) | different body: 1849 bytes built, 407 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-009-node115-spot-user-state-json-copy/harness/Cargo.toml
python3 -B research/work-items/RE-009-node115-spot-user-state-json-copy/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
