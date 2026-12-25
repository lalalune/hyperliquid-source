# Third pretty JSON writer of the exchange state

- Component: exchange; dependencies: none. Issues: #3919, #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c40be66039`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (2,675 bytes, 2,297 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2c6c800` | 2,675 | main | `<exchange_state_json::record::Exchange as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_js` |

Builds: `main` is `harness/Cargo.toml`, 16 units.

`0x2c6c800` writes the exchange state as pretty JSON into a byte vector: 59 keys, the same as in `0x55fcdf0` (RE-010-i3924-exchange-state-pretty-serialize), at the
same offsets. It is a third copy, for the state type whose first field is written by `0x2a8b400`. Four fields take another path than in `0x55fcdf0`:
`scheduled_freeze_height`, `reserve_accumulators`, `staking_link_tracker` and `user_to_evm_to_l1_wei_remaining`.

The node code has five forms of a field, which the harness gets from plain `serialize_field` calls, the calls that `derive(Serialize)` makes:

| Form in the node | Fields | Stand-in |
| --- | ---: | --- |
| key passed to a shared map-entry function | 25 | `Plain<N>`, with a second use in the record `Shared` |
| `serialize_field` with the key built in, which jumps to the map-entry function | 11 | `Plain<N>`, used once |
| `serialize_field` with the key built in, which calls the writer of the value | 19 | `Own<N>`, used once |
| key, then the writer of the value `(value, serializer)` | 2 | `Own<N>`, used once |
| key, then `collect_seq(serializer, value)` | 2 | `Seq<N>` |

`N` numbers the distinct called functions, so every called function of the node has one stand-in and the reverse. That only the first four fields of the last two
kinds are written in place follows from the compiler: each `?` leaves the smaller estimated probability to the way that goes on, and after four fields the
calls count as rare and are no longer inlined. The harness does nothing for it.

Observed: keys, their order, offsets, called functions, argument order, and the panic locations of serde_json 1.0.154. Not known: the field types. Every field is a
stand-in of one byte at the observed offset, so sizes of fields and the total size are not claimed. Key names are texts in the node; the record name is inferred.

Build devices: the stand-in types; `Shared`; second callers for the two sequence writers; and `Text`, a record written with `collect_str`, which gives serde_json's text
writer a second caller, so that `serialize_key` stays a function as in the node. `record.rs` was generated from the decoded field steps.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 51 referenced symbols: 36 equal body; 15 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<exchange_state_json::Own<0> as serde_core::ser::Serialize>::serialize::<&mut serde_json::` | `0x2a8b400` | exchange struct serialize ExchangeCompactC (RE-010-i3919-exchange-remaining-relocations) | different body: 45 bytes built, 1118 in the node |
| `<exchange_state_json::Own<3> as serde_core::ser::Serialize>::serialize::<&mut serde_json::` | `0x2897360` | struct serialize AgentTracker (RE-010-i3919-exchange-remaining-relocations) | different body: 52 bytes built, 787 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x25a0fb0` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry [serde_json 1 (RE-002-node115-json-map-entry-payloads-link) | different body: 165 bytes built, 151 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x25b3680` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry [serde_json 1 (RE-002-node115-json-map-entry-payloads-link) | different body: 169 bytes built, 151 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x2597070` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser12S (RE-001-i3906-foundation-relocations-wave5) | different body: 169 bytes built, 252 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x2595b00` | Serializer generic instantiated for an Action payload (_ZN10serde_core3ser12Seri (RE-010-alt-action-serializers) | different body: 169 bytes built, 273 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x2594f30` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry [serde_json 1 (RE-002-node115-json-map-access-writers-link) | different body: 168 bytes built, 151 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x25a1b50` | serde_core pretty timestamp entry [FDE twin of; relocation destinations unverifi (RE-001-node115-foundation-fde-twins) | different body: 169 bytes built, 165 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x2590810` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-json-map-entry-integers-link) | different body: 169 bytes built, 258 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x25a2440` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry [serde_json 1 (RE-002-node115-serde-json-callers-link) | different body: 169 bytes built, 291 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x25a16e0` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry [serde_json 1 (RE-002-node115-serde-json-zmij-link) | different body: 169 bytes built, 390 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x25b4e40` | same compiled body as node115-exchange-serialize-entry-option-464c5b0, but 1 of  (RE-001-node115-exact-copy-registration) | different body: 169 bytes built, 233 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x25b46d0` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-json-map-entry-specializations-link) | different body: 169 bytes built, 232 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x254ce60` | serde_core::ser::Serializer::collect_seq, type not identified: same compiled bod (RE-002-node115-partial-sibling-bodies) | different body: 819 bytes built, 808 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x2571490` | serde_core 1.0.229 _ZN10serde_core3ser10Serializer11collect_seq17h1d50d00e154111 (RE-002-node115-deps-wave-alloy-serde) | different body: 835 bytes built, 824 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-exchange-state-json-copy/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-exchange-state-json-copy/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
