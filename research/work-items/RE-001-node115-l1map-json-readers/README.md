# JSON readers of three L1Map values and of one enum key

- Component: foundation; dependencies: vendored-crates. Issues: #3906, #11389.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `c40be66039`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 4 complete functions of the node (6,748 bytes, 6,156 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2cec1a0` | 1,228 | enum8 | `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deserializer>::deserialize_enum::<<l1map_json_readers::types::Hip3Act` |
| `0x2d1ce30` | 1,863 | main | `<l1map_json_readers::types::OutcomeSets as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>` |
| `0x2d22e00` | 1,792 | main | `<l1map_json_readers::types::Reserves as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>` |
| `0x4d9d3b0` | 1,865 | main | `<l1map_json_readers::types::FirewallIps as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deserializer<serde_json::read::StrRead>>` |

Builds: `main` is `harness/Cargo.toml`, 5 units, flags `['--cfg=d0', '--cfg=d3', '--cfg=d6', '--cfg=d8', '--cfg=d16', '--cfg=d19', '--cfg=f3', '--cfg=v2', '--cfg=w0']`; `enum8` is `harness/Cargo.toml`, 8 units, flags `['--cfg=d0', '--cfg=d1', '--cfg=d2', '--cfg=d3', '--cfg=d4', '--cfg=d5', '--cfg=d6', '--cfg=d7', '--cfg=d8', '--cfg=d9', '--cfg=d10', '--cfg=d11', '--cfg=d12', '--cfg=d13', '--cfg=d14', '--cfg=d15', '--cfg=d16', '--cfg=d17', '--cfg=d18', '--cfg=d19', '--cfg=f0', '--cfg=f1', '--cfg=f2', '--cfg=f3', '--cfg=f4', '--cfg=f5', '--cfg=f6', '--cfg=f7', '--cfg=v0', '--cfg=v1', '--cfg=v2', '--cfg=w0']`.

`0x2d1ce30`, `0x2d22e00` and `0x4d9d3b0` read one `L1Map` (the node's ordered map: a ring of pairs while it is small, a tree when it is large) from JSON text.
Each is `L1Map::deserialize` with `serde_json`'s `Deserializer::deserialize_any` inlined: skip white space, then look at the first byte. `[` goes to
`visit_seq` and `end_seq`, `{` to `visit_map` and `end_map`; every other value ends in `Error::invalid_type`.

| Function | Frame | Row of the ring | Called by |
| --- | ---: | ---: | --- |
| `0x2d1ce30` | 0xd0 | 32 bytes, with drop glue | `0x1ecec00`, reader of a deployer record, at two places |
| `0x2d22e00` | 0xb0 | 80 bytes, no drop glue | `0x1d70840` and `0x1d7f620`, readers of the exchange state |
| `0x4d9d3b0` | 0xd0 | 40 bytes, with drop glue | `0x52581f0`, reader of the peer firewall list |

`0x2cec1a0` is `Deserializer::deserialize_enum` for the key of the fourth map of this family (`0x2d1c6e0`, which is **not** equal yet and is not registered here):
15 variants without data and one variant around an enum of 8 variants, which `0x2bc6c60` reads.

Observed: bytes, offsets, call targets, row sizes, the number of variants, and the panic locations `serde_json/src/read.rs:570:9`, `de.rs:1434:17`,
`de.rs:1445:17` and `de.rs:1882:17`. Inferred: all type and field names. The variant names are used only in called functions, so these bodies do not check them.
`0x4d9d3b0` calls its own copies of the `serde_json` helpers (`0x5259050`, `0x525a7b0`, `0x525a6f0` ..); the other three call the copies near `0x1d75420`.

The map type comes unchanged from the crate `m` of RE-001-node115-foundation-l1-map-serde-visitors, serde and serde_json from the vendored sources.

Build devices, found by a random search over optional code and unit counts: 5 codegen units with the optional parts `d0 d3 d6 d8 d16 d19 v2 w0` (extra users
of drop glue and readers) and the filler module `f3`; for `0x2cec1a0` 8 units with all optional parts. They only move the boundaries of the codegen units and say
nothing about calls or units in the node.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 40 referenced symbols: 22 equal body; 13 different body; 3 same length; 1 static or table; 1 not compiled by this harness. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<std::io::error::Error>` | `0x2df7230` | core (rustc-1.95.0-sysroot) _ZN4core3ptr42drop_in_place$LT$std..io..error..Error (RE-002-node115-wave20-alloc-drop-link) | different body: 173 bytes built, 209 in the node |
| `core::ptr::drop_in_place::<std::io::error::Error>` | `0x4df4820` | core (rustc-1.95.0-sysroot) _ZN4core3ptr42drop_in_place$LT$std..io..error..Error (RE-002-node115-wave20-alloc-drop-link) | different body: 173 bytes built, 209 in the node |
| `<<state_map::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<l1map_jso` | `0x27c3310` | same compiled body as node115-foundation-deployer-sets-3728550, but 6 of 22 call (RE-001-node115-exact-copy-registration) | different body: 775 bytes built, 966 in the node |
| `<<state_map::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<l1map_jso` | `0x27f4250` | <<alt_state_decode::L1Map<K,V> as serde_core::de::Deserialize>::deserialize::Row (RE-001-node115-foundation-json-harness-neighbours) | different body: 618 bytes built, 807 in the node |
| `<<state_map::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<l1map_jso` | `0x278e1c0` | L1Map<exch::Spot, records::ReserveAccumulator> visit_map::<serde_json::de::MapAc (RE-001-node115-foundation-l1-map-serde-visitors) | different body: 545 bytes built, 546 in the node |
| `<<state_map::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<l1map_jso` | `0x27fb120` | SmallMap MapVisitor::visit_seq (ContentDeserializer/FlatMapAccess) (RE-001-node115-foundation-smallmap-content-wave5) | different body: 529 bytes built, 526 in the node |
| `<<state_map::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<core::net` | `0x596ceb0` | L1Map<Ipv4Addr, FirewallEntry> JSON visit_map over StrRead, row growth through a (RE-001-node115-l1map-ip-entry-json) | same length, 439 fixed bytes differ |
| `<<state_map::map::L1Map<_, _> as serde_core::de::Deserialize>::deserialize::Rows<core::net` | `0x59adf80` | <small_map::de::MapVisitor<K,V> as serde_core::de::Visitor>::visit_seq (RE-001-node115-harness-units) | different body: 497 bytes built, 553 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x5259050` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::error` | `0x1d77b20` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$5error17hffb90492f3ae96ceE (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 71 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::error` | `0x525a6a0` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$5error17hffb90492f3ae96ceE (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 71 in the node |
| `<alloc::collections::btree::map::BTreeMap<l1map_json_readers::types::OutcomeAction, alloc:` | `0x2474250` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-imports-link) | different body: 206 bytes built, 985 in the node |
| `<alloc::collections::btree::map::BTreeMap<l1map_json_readers::types::Spot, l1map_json_read` | `0x2479f10` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-sysroot-imports-link) | same length, 18 fixed bytes differ |
| `<alloc::collections::vec_deque::VecDeque<(l1map_json_readers::types::OutcomeAction, alloc:` | `0x24fffc0` | alloc (rustc-1.95.0-sysroot) drop for an L1Map row layout [stand-in types] (RE-001-i3906-foundation-relocations-wave5) | different body: 278 bytes built, 632 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | same length, 26 fixed bytes differ |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-001-node115-l1map-json-readers/harness/Cargo.toml
python3 -B research/work-items/RE-001-node115-l1map-json-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
