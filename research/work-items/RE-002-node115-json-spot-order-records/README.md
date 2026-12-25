# Pretty JSON writers of the spot state and of the cancel action row

- Component: action-wire, exchange; dependencies: none. Issues: [3929, 3919, 3912].
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `d40ce4420b`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (1,531 bytes, 1,354 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x22e6ba0` | 870 | spot | `<json_spot::spot::Spot as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyF` |
| `0x3c24830` | 661 | cancel | `<json_spot::state::Cancel as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::Pret` |

Builds: `spot` is `harness/Cargo.toml`, 2 units, flags `['--cfg=ent', '--cfg=ent2', '--cfg=ent4', '--cfg=fill', '--cfg=othv']`; `cancel` is `harness/Cargo.toml`, 4 units, flags `['--cfg=ent2']`.

## What the functions do

Both functions write one record as an object through serde_json 1.0.154's `PrettyFormatter` into a `Vec<u8>`.

Observed in the node (keys, order, offsets, callees):

| Function | Bytes | Fields: key at offset |
| --- | ---: | --- |
| 0x22e6ba0 | 870 | meta 0x10 (0x2925f90), user_states 0x370 (0x2546f80, serializer first), daily_exchange_scaled_and_raw_vlms 0x4d0, token_to_genesis 0x4f0, token_to_max_supply 0x510, token_fees_collected 0x530 (both 0x25a5470), native_token 0, spot_dusting_opted_out_users 0x5c8, evm_transfer_escrows 0x550, eec 0x5b0, eebl 0x5e0, token_to_pending_evm_contract 0x570, pmr 0x590, soh 0x3b8 |
| 0x3c24830 | 661 | a at 8 (0x4647740), o u64 at 0 (0x37be790) |

0x22e6ba0 is the first copy of the spot state writer: 0x5af02c0 (RE-010-node115-spot-state-pretty-5af02c0) has the same keys and offsets.
The only difference in shape is spot_dusting_opted_out_users, which is a call of its own function here and an entry with the key as an
argument there. Its caller is 0x2a8b400 (the exchange record).

0x3c24830 is reached only from the sequence writer 0x463b150, and that only from 0x3c25160, the writer of `CancelAction`: it writes one
cancel, the asset `a` first and the order id `o` second, although the order id comes first in memory.

Inferred: the type names, and the types of the fields whose writers are separate functions. Those are stand-ins (`Far`, `Seq`, `List`). For
the spot state they have the size of the gap in the node's record; only the addresses of their writers are tied to the node. In the cancel row the node
has a u32 asset at 8 in a row of 16 bytes (0x463b150 steps by 16, 0x4647740 loads a u32). The harness writes a list of 8 bytes in its place, because the
writer of a u32 is inlined there (732 bytes). In the build `spot`, where the cancel row is only an extra user, the list has 24 bytes: with 8 bytes
0x22e6ba0 comes out at 842 bytes. Both records are `repr(C)` in the node's
memory order with a writer in the node's key order in the form of `derive(Serialize)`.

## What decided the match

- `spot`: 2 codegen units with the optional parts `ent`, `ent2`, `ent4`, `othv` and `fill`. They are further users of
  `SerializeMap::serialize_entry`, an enum with struct variants and generic users of `Vec`; without them `SerializeStruct::end` stays a call
  (842 bytes) or the first length update is `inc [mem]` (867 bytes).
- `cancel`: 4 codegen units with `ent2`.
- The parts were found by `hlm search` and reduced to what is needed. They are a build device and say nothing about the node's own calls.
- The module that a type is declared in matters, because it moves the partition: with the same types in one module nothing was equal.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 25 referenced symbols: 18 equal body; 6 different body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `json_spot::parts::sequence::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, se` | `0x2546f80` | serde_json 1.0.154 PrettyFormatter collect_seq monomorph; element types are layo (RE-002-i3929-json-collect-seq-p10) | different body: 46 bytes built, 1653 in the node |
| `<json_spot::parts::Far<108, 22> as serde_core::ser::Serialize>::serialize::<&mut serde_jso` | `0x2925f90` | assets struct serialize SpotMeta (RE-004-i3908-assets-relocations-wave2) | different body: 40 bytes built, 756 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x4647740` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-json-map-entry-integers-link) | different body: 630 bytes built, 263 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x259dbc0` | Serde JSON SerializeMap::serialize_entry entry24 [FDE twin of; relocation destin (RE-001-i3906-foundation-relocations-wave3) | different body: 1333 bytes built, 349 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x258fdd0` | Serde JSON SerializeMap::serialize_entry entry96 [FDE twin of; relocation destin (RE-001-i3906-foundation-relocations-wave3) | different body: 1333 bytes built, 358 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x25a5470` | serde_json (1.0.154) Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry, e (RE-001-i3906-foundation-relocations-wave3) | different body: 1333 bytes built, 344 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-json-spot-order-records/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-json-spot-order-records/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
