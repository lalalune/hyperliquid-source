# action-wire: MessagePack writers of a delayed action, second copy in the node

- Component: action-wire; dependencies: none. Issues: #3912.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `f52fc1d663`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (2,070 bytes, 1,862 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2755900` | 842 | main | `DelayedAction Serialize, MessagePack, borrowed buffer (second copy)` |
| `0x2755c50` | 1,228 | main | `DelayedAction Serialize, MessagePack, owned buffer (second copy)` |

Builds: `main` is `harness/Cargo.toml`, 16 units.

## What the functions do

Both write one delayed action with rmp-serde as a map or an array of six fields: `user` (20 bytes at +0x110), `action` (+0x10, by its own writer), `id` (+0x100, a record of the two integers `height` and `tx_index`), `is_frontend` (+0x124), `expires_after` (an optional integer at +0) and `broadcaster` (an enum at +0x125 with the arms `Evm`, 32 bytes, and `Broadcaster`, an address). `0x2755c50` writes into the buffer that rmp-serde uses for a sequence of unknown length, `0x2755900` into the caller's buffer. Their only caller is `0x21fc220`, the writer of the map from a time to the actions that wait for it.

RE-010-i3924-delayed-action-rmp-serialize and RE-022-i3924-delayed-action-vecref-serialize matched three siblings (`0x4d75830`, `0x4d75be0`, `0x3beeb30`). The two functions here are the same source in another crate.

## What decided the match

- The address is a newtype named `Address` around the 20 bytes, inside another newtype. Its writer goes through `serialize_newtype_struct` of rmp-serde (`0x226e3e0`, `0x2277b70`), which compares the name with that of an extension type.
- LLVM treats a call as cold when its block runs in less than 2 percent of all calls of the function, and then builds in only what costs less than 45. Every `?` halves the frequency. That is why the keys `user`, `action` and `id` are written in place, the later keys by calls, and why the field writer of `broadcaster` stays a function of its own (`0x282de90`, `0x282f570`). The keys therefore only come out right when the number of checks before them is right.
- `height` must be a plain integer, or a type whose writer lives in the same codegen unit. Only then does LLVM pass the two integers of `id` by value, and load both before the key is written, as the node does.

## Build devices

- `Action` is a stand-in of 240 bytes with a writer of its own.
- The crate `pre` holds the global allocator, so that it is not in the crate under study.
- Sixteen codegen units, which is also the default. The parts of `users.rs` and the fillers `weigh` in `main.rs` are optional (`--cfg`) and are off in this build; they were used to look at other partitions.

## Names

The field names, `Address`, `Evm` and `Broadcaster` are strings of the node. The names of the other types and modules are ours.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 17 referenced symbols: 9 equal body; 8 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `rmp::encode::str::write_str::<alloc::vec::Vec<u8>>` | `0x25e8bf0` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17h3f249a222d9295f5E (RE-002-node115-rmp-encode-link) | different body: 532 bytes built, 650 in the node |
| `rmp::encode::str::write_str::<&mut rmp_serde::encode::FallibleWriter>` | `0x25e8750` | rmp (0.8.14) _ZN3rmp6encode3str9write_str17hd6065b10f889bfd1E (RE-002-node115-rmp-encode-link) | different body: 1270 bytes built, 1184 in the node |
| `rmp::encode::uint::write_uint::<alloc::vec::Vec<u8>>` | `0x25e9f10` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17heea0878d17249746E (RE-002-node115-rmp-encode-link) | different body: 926 bytes built, 901 in the node |
| `rmp::encode::uint::write_uint::<&mut rmp_serde::encode::FallibleWriter>` | `0x25e9c70` | rmp (0.8.14) _ZN3rmp6encode4uint10write_uint17hcdaeb6ecca4a11c8E (RE-002-node115-rmp-encode-link) | different body: 1966 bytes built, 658 in the node |
| `<delayed::delay::Action as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode` | `0x2bcbbf0` | Action serializer dispatch (RE-010-i3912-action-serializer-2bcbbf0) | different body: 19 bytes built, 10613 in the node |
| `<delayed::delay::Action as serde_core::ser::Serialize>::serialize::<&mut rmp_serde::encode` | `0x2bce570` | Action serializer dispatch (RE-010-i3912-action-serializer-match) | different body: 19 bytes built, 10613 in the node |
| `<rmp_serde::encode::Compound<alloc::vec::Vec<u8>, rmp_serde::config::DefaultConfig> as ser` | `0x282de90` | exact copy of node115-state-reply-fields-4e0db30; every callee and data referent (RE-001-node115-exact-copy-registration) | different body: 739 bytes built, 192 in the node |
| `<rmp_serde::encode::Compound<&mut rmp_serde::encode::FallibleWriter, rmp_serde::config::De` | `0x282f570` | same compiled body as node115-evm-rescue-field-233a5b0, but 2 of 3 callee/data r (RE-001-node115-exact-copy-registration) | different body: 268 bytes built, 92 in the node |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-005-node115-delayed-action-rmp-writers/harness/Cargo.toml
python3 -B research/work-items/RE-005-node115-delayed-action-rmp-writers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
