# Second pretty JSON writer of the spot token record

- Component: assets; dependencies: none. Issues: #3908, #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c40be66039`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (899 bytes, 783 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x3c43f00` | 899 | main | `<token_info_json::TokenInfo as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::Pr` |

Builds: `main` is `harness/Cargo.toml`, 16 units.

`0x3c43f00` writes the spot token record as pretty JSON into a byte vector. It has the keys and offsets of `0x2926800` (RE-001-node115-token-info-pretty-2926800).
Two fields differ: `full_name` (+0x68) and `seeded_usdc` (+0) are written by the shared map-entry functions `0x4649970` and `0x4641c20` with the key passed in,
where `0x2926800` calls a `serialize_field` with the key built in.

What the difference depends on: serde_json's `serialize_field` is one generic function per field type. Where a single call of it remains, the compiler builds the
key into it and keeps it; otherwise it is inlined and the map-entry function is called with the key.

Control: the harness reproduces both copies from the same record. `Shared` holds second uses of field types. With an `Option<String>` and an `Option<Wei>` in it
the compiled function equals `0x3c43f00` (at 8 and 16 units); without these two (parts `u3 u4`) it equals `0x2926800`. The inference for the node is that the
unit of `0x3c43f00` holds another record with fields of these two types; which one is not known.

Observed: bytes, keys, offsets (size 0x158, `deployer` at +0x142), that `annotation` is written only when present, call targets, and the panic locations of
serde_json 1.0.154. Inferred: type names and the meaning of the bytes that this function only passes on. `Freeze` is a stand-in: the offsets fix its size, and its
writer gives a set or null.

The field types come from RE-002-node115-trading-state-encoders, whose modules are used from their place; `main.rs` is its `body.rs` with this record added and
other roots. `serialize` is written out like the derived code because the keys come in another order than the offsets, which `repr(C)` fixes. Earlier packets needed
helper functions marked `inline(never)` for this record; here none is used.

Build device: `Shared` and the list of roots in `main`.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 19 referenced symbols: 13 equal body; 6 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x4592eb0` | serde_json (1.0.140) _ZN100_$LT$$RF$mut$u20$serde_json..ser..Serializer$LT$W$C$F (RE-002-i3929-zforks-vendor-peer-relocations) | different body: 306 bytes built, 323 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x3d2b6d0` | serde_json 1.0.154: <serde_json::ser::Compound<W,F> as serde_core::ser::Serializ (RE-002-node115-json-field-adapters-link) | different body: 201 bytes built, 55 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4642c50` | map entry with a list of order ids, pretty JSON (RE-002-node115-state-sequence-writers) | different body: 958 bytes built, 943 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4641c20` | serde_json 1.0.154 Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry<str, (RE-001-i3906-foundation-relocations-wave5) | different body: 221 bytes built, 348 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x46505b0` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser12S (RE-001-i3906-foundation-relocations-wave5) | different body: 142 bytes built, 252 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4646890` | Consensus JSON pretty_number [FDE twin of; relocation destinations unverified] (RE-001-i3906-foundation-relocations-wave3) | different body: 142 bytes built, 251 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-004-node115-token-info-json-copy/harness/Cargo.toml
python3 -B research/work-items/RE-004-node115-token-info-json-copy/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
