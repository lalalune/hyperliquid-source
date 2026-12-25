# RE-002 #11389 #3929: `serde_json::Value` read into serde's `Content`, node #115 function 0x2631d50

- Component: foundation; dependencies: vendored-crates. Issues: #11389, #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `fffb7793dd`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (624 bytes, 543 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2631d50` | 624 | main | `<serde_json::value::Value as serde_core::de::Deserializer>::__deserialize_content_v1::<serde::private::de::content::ContentVisitor>` |

Builds: `main` is `harness/Cargo.toml`, 7 units.

The function turns a `serde_json::Value` into the buffered `Content` that serde reads untagged enums and flattened structs from. It is
`<Value as Deserializer>::__deserialize_content_v1::<ContentVisitor>` of serde_json 1.0.152 and serde 1.0.229. Two of its callers, `0x26fdcd0` and
`0x26fe030`, are readers of `alloy_rpc_types_eth::filter::ValueOrArray`; the harness has the same shape in `OneOrMany`.

What the node code shows:

- The map is an `IndexMap` (feature `preserve_order`): the function frees a hashbrown table and drops a `vec::IntoIter` of 104-byte buckets.
- The two hashbrown panic locations are `hashbrown-0.15.2/src/raw/mod.rs` 2489:9 and 169:43 in the node's `z_vendor` directory. indexmap 2.7.1 with
  hashbrown 0.15.2 gives both. The older harness of RE-002-node115-thinlto-wave3-census compiles the same code bytes with hashbrown 0.17.2, but its
  location is `raw.rs` 2642:9, so that build was rejected.

The other readers in `main` are a build device. The node calls `visit_array`, the `IntoIter` drop, `invalid_length` and two drop functions from here,
and rustc keeps them out of line only when they have more users. The set of users and the unit count (7) come from a random search over 12 optional
users and 11 unit counts. They say nothing about which types the node reads.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 11 referenced symbols: 7 equal body; 1 different body; 1 same length; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x26ae950` | same compiled body as node115-fp-i3922-jsonrpc-result-drop-174e3c0, but 4 of 13  (RE-001-node115-exact-copy-registration) | different body: 425 bytes built, 417 in the node |
| `<serde::private::de::content::ContentVisitor as serde_core::de::Visitor>::visit_map::<&mut` | `0x21e0830` | serde (1.0.229) _ZN87_$LT$serde..private..de..content..ContentVisitor$u20$as$u20 (RE-002-node115-thinlto-external-slots-link) | same length, 203 fixed bytes differ |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-content-value-hashbrown/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-content-value-hashbrown/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
