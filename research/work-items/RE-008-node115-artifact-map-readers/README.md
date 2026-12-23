# RE-008 node #115: eleven more JSON object readers of the node-runtime artifact types

- Component: node-runtime; dependencies: none. Issues: #3927 #3929.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c3d51d62be`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 11 complete functions of the node (26,015 bytes, 23,781 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1578650` | 1,894 | u9a | `<serde_json::map::Map<alloc::string::String, serde_json::value::Value> as serde_core::de::Deserializer>::deserialize_any::<<node_artifacts::NodeMetada` |
| `0x1578dc0` | 1,371 | u9a | `<serde_json::map::Map<alloc::string::String, serde_json::value::Value> as serde_core::de::Deserializer>::deserialize_any::<<node_artifacts::VisorMetad` |
| `0x15794e0` | 2,600 | u9a | `<serde_json::map::Map<alloc::string::String, serde_json::value::Value> as serde_core::de::Deserializer>::deserialize_any::<<node_artifacts::HotfixMeta` |
| `0x157a6a0` | 2,190 | u9b | `<serde_json::map::Map<alloc::string::String, serde_json::value::Value> as serde_core::de::Deserializer>::deserialize_any::<<node_artifacts::IndexedArt` |
| `0x157bf20` | 3,220 | u10 | `<serde_json::map::Map<alloc::string::String, serde_json::value::Value> as serde_core::de::Deserializer>::deserialize_any::<<node_artifacts::NodeArtifa` |
| `0x4e26290` | 2,600 | u9a | `<serde_json::map::Map<alloc::string::String, serde_json::value::Value> as serde_core::de::Deserializer>::deserialize_any::<<node_artifacts::HotfixMeta` |
| `0x4e26cc0` | 2,197 | u9a | `<serde_json::map::Map<alloc::string::String, serde_json::value::Value> as serde_core::de::Deserializer>::deserialize_any::<<node_artifacts::IndexedArt` |
| `0x4e27560` | 3,924 | u9a | `<serde_json::map::Map<alloc::string::String, serde_json::value::Value> as serde_core::de::Deserializer>::deserialize_any::<<node_artifacts::HotfixArgs` |
| `0x4e28680` | 1,371 | u9a | `<serde_json::map::Map<alloc::string::String, serde_json::value::Value> as serde_core::de::Deserializer>::deserialize_any::<<node_artifacts::VisorMetad` |
| `0x4e28be0` | 2,754 | u6 | `<serde_json::map::Map<alloc::string::String, serde_json::value::Value> as serde_core::de::Deserializer>::deserialize_any::<<node_artifacts::NodeArtifa` |
| `0x4e296b0` | 1,894 | u9a | `<serde_json::map::Map<alloc::string::String, serde_json::value::Value> as serde_core::de::Deserializer>::deserialize_any::<<node_artifacts::NodeMetada` |

Builds: `u9a` is `harness/Cargo.toml`, 9 units, flags `['--cfg=d0', '--cfg=d1', '--cfg=d2', '--cfg=d3', '--cfg=d4', '--cfg=d5', '--cfg=d6', '--cfg=d7', '--cfg=d8', '--cfg=d9', '--cfg=d10', '--cfg=d12', '--cfg=d13', '--cfg=d15', '--cfg=f0', '--cfg=f2', '--cfg=f3', '--cfg=f4', '--cfg=f5', '--cfg=f7']`; `u9b` is `harness/Cargo.toml`, 9 units, flags `['--cfg=d0', '--cfg=d1', '--cfg=d2', '--cfg=d3', '--cfg=d4', '--cfg=d5', '--cfg=d6', '--cfg=d7', '--cfg=d8', '--cfg=d9', '--cfg=d10', '--cfg=d11', '--cfg=d12', '--cfg=d13', '--cfg=d15', '--cfg=f0', '--cfg=f3', '--cfg=f4', '--cfg=f5', '--cfg=f6', '--cfg=f7']`; `u6` is `harness/Cargo.toml`, 6 units, flags `['--cfg=d3', '--cfg=d6', '--cfg=d8', '--cfg=d9', '--cfg=d10', '--cfg=d11', '--cfg=d15', '--cfg=f4', '--cfg=f5', '--cfg=f6']`; `u10` is `harness/Cargo.toml`, 10 units, flags `['--cfg=d0', '--cfg=d1', '--cfg=d2', '--cfg=d3', '--cfg=d4', '--cfg=d5', '--cfg=d6', '--cfg=d7', '--cfg=d8', '--cfg=d9', '--cfg=d10', '--cfg=d12', '--cfg=d13', '--cfg=d15', '--cfg=o1', '--cfg=f0', '--cfg=f2', '--cfg=f3', '--cfg=f4', '--cfg=f5', '--cfg=f7']`.

This packet continues [RE-008-node115-artifact-map-decoders](../RE-008-node115-artifact-map-decoders/), which matched three of the family's functions and
gave the types and field names used here (`harness/src/artifacts.rs`). Each function is `serde_json::Map<String, Value>::deserialize_any` with the derived
`visit_map` of one artifact type inlined: it frees the map's hash table, walks the entries, compares the keys with the field names and reports a duplicate
or a missing field by name. Those names are what ties a function to its type. The type names are descriptive.

**What was missing before.** The earlier packet stopped at two instructions in another order: the address of the entry iterator (`lea r13, [rsp + ..]`) came
before the end address of the entries (`imul .., 0x68`), and in the node it comes after it. The order is decided before the final link: it changes with whether
`into_iter` was already inlined into serde_json's `MapDeserializer::new` when that crate was compiled, and so with how serde_json is split into codegen units.
Four settings gave the node's order here:

- hashbrown 0.15.2 without its `inline-more` feature (with `allocator-api2`), serde_json at the default 16 units; this packet uses it
- serde_json with the feature `float_roundtrip`
- serde_json alone at 1, 6, 7 or 10 units, with `inline-more` on

The bytes do not tell which one the node was built with. The first needs no special unit count, so it is the likeliest, but that is an inference.
Versions of serde (1.0.228, 1.0.229), serde_json (1.0.149 to 1.0.157) and indexmap (2.7.1, 2.10.0) made no difference.

**Build devices.** The remaining differences were inlining decisions, which depend on how many other users the helpers have and on the unit they land in. The
`d0` to `d15` parts of `harness/src/main.rs` are such users, `f0` to `f7` are filler, and `builds` in `cases.json` lists the sets and unit counts that a random
search over them found. They say nothing about what the node itself calls.

**Several copies of one callee.** Each function drops a `Value` through two different local copies of `drop_in_place<Value>`, one per codegen unit, in the build
as in the node. The binding lists the node's copies, and `verify.py` requires that each compiled copy stands for exactly one of them.

`NodeArtifact` at `0x157bf20` (3,220 bytes) uses a third copy (`0x15dda60`, at +0x372). In the node that copy belongs to the unit that also holds
`<Option<f64> as Deserialize>::deserialize::<Value>` (`0x15d1d90` calls it), and this reader has that function inlined for its optional field. rustc puts it into
the unit of `core::option`, which was merged with another one in the builds above. The part `o1` gives the unit of `core::option` more weight (a method whose
self type is an `Option`, with statements that compile to nothing), so that it stays separate; build `u10` then has all three copies where the node has them.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 64 referenced symbols: 45 equal body; 13 different body; 3 static or table; 1 same length; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x158ab60` | rustc 1.95.0 _ZN4core3ptr45drop_in_place$LT$serde_json..value..Value$GT$17h03e09 (RE-002-node115-json-bucket-vector-link) | different body: 465 bytes built, 529 in the node |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x158ab60` | rustc 1.95.0 _ZN4core3ptr45drop_in_place$LT$serde_json..value..Value$GT$17h03e09 (RE-002-node115-json-bucket-vector-link) | different body: 481 bytes built, 529 in the node |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x4e50b60` | rustc 1.95.0 _ZN4core3ptr45drop_in_place$LT$serde_json..value..Value$GT$17h2508e (RE-002-node115-json-recursive-cleanups-link) | different body: 481 bytes built, 273 in the node |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x4df4ca0` | same compiled body as node115-fp-i3922-jsonrpc-result-drop-174e3c0, but 4 of 13  (RE-001-node115-exact-copy-registration) | different body: 273 bytes built, 417 in the node |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x150c770` | rustc 1.95.0 _ZN4core3ptr45drop_in_place$LT$serde_json..value..Value$GT$17h03e09 (RE-002-node115-json-bucket-vector-link) | different body: 481 bytes built, 529 in the node |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x15dda60` | rustc 1.95.0 _ZN4core3ptr45drop_in_place$LT$serde_json..value..Value$GT$17h03e09 (RE-002-node115-json-bucket-vector-link) | different body: 273 bytes built, 529 in the node |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x150c770` | rustc 1.95.0 _ZN4core3ptr45drop_in_place$LT$serde_json..value..Value$GT$17h03e09 (RE-002-node115-json-bucket-vector-link) | different body: 385 bytes built, 529 in the node |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x158ab60` | rustc 1.95.0 _ZN4core3ptr45drop_in_place$LT$serde_json..value..Value$GT$17h03e09 (RE-002-node115-json-bucket-vector-link) | different body: 481 bytes built, 529 in the node |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x4e50b60` | rustc 1.95.0 _ZN4core3ptr45drop_in_place$LT$serde_json..value..Value$GT$17h2508e (RE-002-node115-json-recursive-cleanups-link) | different body: 489 bytes built, 273 in the node |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x150c770` | rustc 1.95.0 _ZN4core3ptr45drop_in_place$LT$serde_json..value..Value$GT$17h03e09 (RE-002-node115-json-bucket-vector-link) | different body: 481 bytes built, 529 in the node |
| `core::ptr::drop_in_place::<serde_json::value::Value>` | `0x4df4ca0` | same compiled body as node115-fp-i3922-jsonrpc-result-drop-174e3c0, but 4 of 13  (RE-001-node115-exact-copy-registration) | different body: 481 bytes built, 417 in the node |
| `<artifact_readers::artifacts::L1Map<artifact_readers::artifacts::Address, artifact_readers` | `0x4dab700` | serde_json Value dispatch in L1Map::deserialize with visit_string inlined (RE-002-i3929-elf-value-map) | different body: 224 bytes built, 327 in the node |
| `<core::option::Option<usize> as serde_core::de::Deserialize>::deserialize::<serde_json::va` | `0x4d43fd0` | foundation node115-i3929-spw1-4d43fd0 (RE-002-i3929-serde-prim-vendor-wave1) | different body: 255 bytes built, 268 in the node |
| `<alloc::collections::btree::map::BTreeMap<artifact_readers::artifacts::Address, artifact_r` | `0x5245460` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-containers-link) | same length, 14 fixed bytes differ |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-artifact-map-readers/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-artifact-map-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
