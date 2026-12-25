# Block header as indented JSON, second copy (0x432a7f0)

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3918.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `71b39c1c76`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,472 bytes, 1,300 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x432a7f0` | 1,472 | header | `<alloy_consensus::block::header::Header as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_j` |

Builds: `header` is `harness/Cargo.toml`, 5 units, flags `['--cfg=p_sealed', '--cfg=p_heads', '--cfg=p_map', '--cfg=p_wide', '--cfg=p_wide2', '--cfg=p_wide3', '--cfg=p_sig', '--cfg=p_auth', '--cfg=p_legacy', '--cfg=p_tx', '--cfg=p_tx2', '--cfg=p_tx4', '--cfg=p_data', '--cfg=p_small', '--cfg=p_wd', '--cfg=p_late', '--cfg=p_hashes', '--cfg=w_json', '--cfg=w_fmt']`.

`0x432a7f0` (1,472 bytes) is `<alloy_consensus::Header as Serialize>::serialize` of alloy-consensus 2.1.1 through serde_json 1.0.154 with
`PrettyFormatter` into a `Vec<u8>`. Its callers are 0x44f1570 (the sealed header) and 0x4656350 (an entry that holds a list).

Observed: the registered copy 0x22db3b0 (1,492 bytes, RE-002-i11389-alloy-header-owned-writer) writes the same keys in the same order. The two
differ in what is called. Here `extraData` goes through `SerializeStruct::serialize_field` (0x43ca9d0) and the closing bracket through
`SerializeStruct::end` (0x43cae50); the other copy calls `serialize_entry` and `end_object`. In both, `difficulty` goes through
`serialize_entry` (0x4665180) after a test of the compound's state that is written in place.

Build devices, not claims about the node: 5 codegen units; records with further 256-bit numbers, hashes and byte strings and four transaction
types as users of the same field writers; two bodies of plain statements (`w_json`, `w_fmt`) that keep the unit of serde_json apart.
Builds at 4, 8 and 16 units with similar users but without the weights gave 1,450 bytes: `difficulty` then goes through a `serialize_field`
instance of its own. Which of the two weights and which users are needed was not reduced further.
The names of the harness records are ours. No address of a transaction or number writer of the harness is claimed.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 22 referenced symbols: 19 equal body; 3 different body. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<alloy_primitives::bits::fixed::FixedBytes<20> as serde_core::ser::Serialize>::serialize::` | `0x3d40320` | exact copy of node115-evm-pretty-transfer-4e2dcf0; every callee and data referen (RE-001-node115-exact-copy-registration) | different body: 195 bytes built, 814 in the node |
| `<alloy_primitives::bits::fixed::FixedBytes<32> as serde_core::ser::Serialize>::serialize::` | `0x3d3f8d0` | exact copy of node115-evm-pretty-transfer-4e2f650; every callee and data referen (RE-001-node115-exact-copy-registration) | different body: 196 bytes built, 324 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x43ca9d0` | Pretty JSON field: extraData (RE-001-i3929-pretty-extra-data) | different body: 206 bytes built, 201 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-011-node115-alloy-header-json/harness/Cargo.toml
python3 -B research/work-items/RE-011-node115-alloy-header-json/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
