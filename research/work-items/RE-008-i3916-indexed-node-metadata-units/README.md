# RE-008 #11389 #3929: functions of node #115 from the i3916-indexed-node-metadata harness at other codegen-unit counts

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c49615c0fd`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (1,012 bytes, 909 equal without masking) equals functions that rustc 1.95.0 emits for a committed harness whose source, lock file and profile are unchanged. Only the codegen-unit count of the harness package differs. The count decides what is inlined; it is a build device here, not a claim about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x4e249e0` | 1,012 | indexed_node_metadata-u6 | `serde_json::value::de::visit_array::<<node_artifacts::NodeArtifact as serde_core::de::Deserialize>::deser` |

Builds: `indexed_node_metadata-u6` is [RE-008-i3916-indexed-node-metadata](../RE-008-i3916-indexed-node-metadata/) `Cargo.toml`, target `indexed_node_metadata`, 6 units.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 12 referenced symbols: 6 equal body; 3 different body; 1 same length; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x4df4ca0` | same compiled body as node115-fp-i3922-jsonrpc-result-drop-174e3c0, but 4 of 13  (RE-001-node115-exact-copy-registration) | different body: 537 bytes built, 417 in the node |
| `<node_artifacts::L1Map<node_artifacts::Address, node_artifacts::Address> as serde_core::de` | `0x4dab700` | serde_json Value dispatch in L1Map::deserialize with visit_string inlined (RE-002-i3929-elf-value-map) | different body: 224 bytes built, 327 in the node |
| `<core::option::Option<f64> as serde_core::de::Deserialize>::deserialize::<serde_json::valu` | `0x4d444c0` | foundation node115-i3929-spw1-4d444c0 (RE-002-i3929-serde-prim-vendor-wave1) | different body: 274 bytes built, 219 in the node |
| `<alloc::collections::btree::map::BTreeMap<node_artifacts::Address, node_artifacts::Address` | `0x5245460` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-containers-link) | same length, 14 fixed bytes differ |

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-i3916-indexed-node-metadata/Cargo.toml
python3 -B research/work-items/RE-008-i3916-indexed-node-metadata-units/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
