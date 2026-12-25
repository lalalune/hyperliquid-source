# Third pretty JSON writer of the staking state

- Component: staking; dependencies: none. Issues: #3928, #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c40be66039`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,197 bytes, 1,023 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5611d80` | 1,197 | main | `<staking_state_json::CStaking as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::` |

Builds: `main` is `harness/Cargo.toml`, 16 units.

`0x5611d80` writes the staking state as pretty JSON into a byte vector. It is a third copy next to `0x2c79fa0` (RE-008-staking-json-state) and
`0x3c38550` (RE-008-staking-state-json-3c38550), with the same 26 keys and field offsets. One field differs: `native_token_reserve` at +0x88 is written through
`0x5670570`, a `serialize_field` with its key built in. The two other writers do not call `0x5670570`; they pass the key to the map-entry function themselves.

What the difference depends on: serde_json's `serialize_field` is one generic function per field type. At most places it is inlined, and the map-entry function is
called with the key. Where a single call of it remains, the compiler builds the key into the function and keeps it (as also for one of the three
`BucketGuard` fields). In the harness, `native_token_reserve` gets such a function when no other record writes a field of its type. The inference for the node
is that the unit of `0x2c79fa0` holds a second record with such a field and the unit of `0x5611d80` does not; which record that is, is not known.

Control: the harness reproduces `0x2c79fa0` and `0x5611d80`. The record `Shared` holds second uses of some field types. With a second `Option<Wei>` in it (part `t0`) the
compiled function equals `0x2c79fa0`; without it, it equals `0x5611d80`, at 8, 12 and 16 units alike.

Observed: bytes, keys, offsets, call targets, and the panic locations of serde_json 1.0.154. Inferred: type and field type names. They come from
RE-002-node115-trading-state-encoders, whose modules are used from their place; `main.rs` is its `body.rs` with every field of `CStaking` written always (as in
RE-008-staking-json-state) and other roots.

Build device: `Shared` and the list of roots in `main`. They say nothing about which records the node's unit holds beyond the point above.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 28 referenced symbols: 24 equal body; 4 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<staking_state_json::EpochTracker<staking_state_json::CValidatorStakes> as serde_core::ser` | `0x4d74af0` | same compiled body as node115-staking-tracker-writer-2753f90, but 1 of 22 callee (RE-001-node115-exact-copy-registration) | different body: 779 bytes built, 586 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x5092280` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser12S (RE-005-i3912-alt-serializers-u10) | different body: 1561 bytes built, 1234 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x5070f00` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser12S (RE-005-i3912-alt-serializers-u10) | different body: 1561 bytes built, 1234 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x507d0f0` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser12S (RE-001-i3906-foundation-relocations-wave5) | different body: 142 bytes built, 252 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-staking-state-json-copy/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-staking-state-json-copy/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
