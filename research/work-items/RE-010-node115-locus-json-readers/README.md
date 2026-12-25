# RE-010: node #115 JSON readers of `Locus` at 0x1f7e100 and 0x4112920

- Component: exchange; dependencies: none. Issues: #3919.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `b01a37e171`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (35,519 bytes, 32,664 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1f7e100` | 17,793 | main | `JSON reader of Locus: serde_json Deserializer<StrRead>::deserialize_struct with the derived visitor (16 fields, object or array)` |
| `0x4112920` | 17,726 | second | `JSON reader of Locus: serde_json Deserializer<StrRead>::deserialize_struct with the derived visitor (16 fields, object or array)` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile; `second` is `harness/Cargo.toml`, units as in its profile.

## What the functions do

Two copies of one function (17,793 and 17,726 bytes): `serde_json::de::Deserializer::deserialize_struct` over a string, with the derived visitor of the first exchange state record, `struct Locus with 16 elements`. It skips white space and accepts an object or an array of 16 elements; every other start gives the visitor's type error. The nesting limit of `serde_json` (128) is counted unless it was switched off. The result has 0xba0 bytes; word 0 = 2 means an error, whose box is in word 1.

## Observed in the node

- Fields in the order of the key table, the function that reads the value for each copy, the offset in the result, and the mark that means "not read yet" while the object is read:

| # | Name | Read by (0x1f7e100) | Read by (0x4112920) | Offset | Bytes | Not read yet |
|---|---|---|---|---|---|---|
| 0 | ctx | `0x1f8e960` | `0x409c990` | 0x000 | 0x80 | word 0 = 2 |
| 1 | cls | `0x1e37e00` | `0x3fcf3f0` | 0x7c0 | 0x18 | capacity word = i64::MIN |
| 2 | scl | `0x1eeeca0` | `0x406a900` | 0x080 | 0x5f0 | word 0 = 2 |
| 3 | ftr | `0x1ed4320` | `0x40ebcb0` | 0x7d8 | 0x190 | word 0 = i64::MIN |
| 4 | ust | `0x1e30110` | `0x3fc3510` | 0x968 | 0x48 | word 0 = i64::MIN |
| 5 | chn | `0x2674e40` | `0x467f590` | 0xb9a | 0x1 | byte = 4 |
| 6 | pdl | `0x1e3e5e0` | `0x3fd2570` | 0xb98 | 0x1 | byte = 2 |
| 7 | uaR | `0x2d96820` | `0x3c9ff30` | 0x9f8 | 0x20 | word 0 = i64::MIN + 1 |
| 8 | blp | `0x1f4fd20` | `0x407eed0` | 0x670 | 0x150 | word 0 = 2 |
| 9 | qus | `0x1e33050` | `0x3fcd5d0` | 0xb78 | 0x18 | separate tag = 0 |
| 10 | ctr | `0x1f77820` | `0x40c92d0` | 0xa78 | 0x100 | dword = 0 (the day number) |
| 11 | uac | `0x1e3a290` | `0x3fd0ce0` | 0x9b0 | 0x48 | word 0 = i64::MIN |
| 12 | vlt | `0x2d8ad00` | `0x3c9ce80` | 0xa18 | 0x20 | word 0 = i64::MIN + 1 |
| 13 | hcm | `0x2bc69c0` | `0x44a32a0` | 0xb99 | 0x1 | byte = 3 |
| 14 | pmu | `0x1d77620` | `0x3ef3110` | 0xb90 | 0x8 | separate tag = 0 |
| 15 | msc | `0x1ee2080` | `0x40c5220` | 0xa38 | 0x40 | word 0 = i64::MIN + 1 |

- Unknown keys are skipped by `ignore_value`. A key that occurs twice and a missing field are errors, except that `uaR` and `msc` have a default. The default of `msc` is zero apart from an empty ring and the float 0.4. The MessagePack forms (RE-010-node115-locus-msgpack-readers) treat the same fields the same way.
- After the last value the function checks for the closing bracket itself (`end_map`, `end_seq`) and adds line and column to an error.
- In the object form the old value of `scl` is tested and dropped before the new one is stored; for `blp` this test is gone. `0x1f7e100` also tests `ftr`, `0x4112920` does not. This cannot be seen from outside, because a second key is refused before.
- `0x4112920` drops the I/O part of an error through its own function (`0x3f38b20`), `0x1f7e100` drops the whole error code through one call.
- In both copies the ring and tree containers are dropped in place. `0x1f7e100` calls the drop of the tree iterator of `uaR`, `0x4112920` the drop of the tree itself.

## Inferred

- Rust names and types; `Locus`, `SpotClearinghouse` and the other record names come from strings.
- One call after the last element, which can unwind as far as rustc knows and which LLVM removes: see RE-010-node115-locus-byte-visitor. The harness models it by the zero-sized skipped field `tail`.

## Build devices

- The readers are in a library crate, `state_shell`, with 8 codegen units; a small program calls it. `.cargo/config.toml` selects the name scheme with type arguments, so that the functions can be named.
- Stand-in types for the nested records. They have the size, alignment, unused values (niche) and first field of the node's records, and filler words. `scl`, `ftr`, the rows of `cls` and of `vlt` have fourteen `Owner` fields, so that their drop glue is a function of the calling unit. `blp` has three containers with the row sizes of the node's drop: with them LLVM learns that its drop keeps no pointer and removes the test of the old value.
- `walk` takes the trees apart by value, so that `dying_next` of each map stays a function. For the sets inside `uaR` this decides which drop the reader calls: a call of `dying_next` in a nested loop is inlined up to a cost of 525 instead of 250.
- Feature `second_copy` (build `second`, for `0x4112920`): `ftr` has the same shape as `blp`; the sets inside `uaR` have no second user; `serde_json::from_reader` with a reader that owns an I/O error gives the drop of `std::io::Error` a second user in the unit of the JSON readers.
- These devices reproduce what the two units of the node show. They say nothing about which code of the node has the same effect.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 125 referenced symbols: 85 equal body; 32 different body; 5 same length; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<state_shell::locus::FeeTracker>` | `0x1daed20` | same compiled body as node115-l1-tracker-drop-4875820, but 4 of 38 callee/data r (RE-001-node115-exact-copy-registration) | different body: 379 bytes built, 1409 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::SpotClearinghouse>` | `0x1db5790` | core drop_in_place SpotClearinghouse (RE-007-risk-spot-cleanup-placements) | different body: 379 bytes built, 1730 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::ClsItem>` | `0x230f810` | Clearinghouses element drop, stride 0x510, layout reconstruction (RE-010-i3919-exchange-house-drop) | different body: 379 bytes built, 1097 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::BolePool>` | `0x1dac6e0` | core::ptr::drop_in_place::<alt_state_decode::fam::BolePool> (RE-001-node115-bole-pool-drops) | different body: 872 bytes built, 619 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::FeeTracker>` | `0x3f3c160` | FeeTracker drop from the JSON state reader (RE-004-fees-tracker-drop) | different body: 872 bytes built, 1491 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::SpotClearinghouse>` | `0x3f43120` | exact copy of node115-risk-spot-clearinghouse-dispatch-30306c0; every callee and (RE-001-node115-exact-copy-registration) | different body: 379 bytes built, 1642 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::ClsItem>` | `0x3d93110` | core clearinghouse row drop with inline metadata and three opaque children (RE-001-node115-clearinghouse-vector) | different body: 379 bytes built, 982 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::BolePool>` | `0x3f39ab0` | core::ptr::drop_in_place::<alt_state_decode::fam::BolePool> (RE-001-node115-bole-pool-drops) | different body: 872 bytes built, 619 in the node |
| `<state_shell::locus::Chain as serde_core::de::Deserialize>::deserialize::<&mut serde_json:` | `0x2674e40` | Deserialize for SignatureTrackerName (RE-010-alt-action-deserializers) | different body: 705 bytes built, 684 in the node |
| `<state_shell::locus::Hip3CrossMarginTradingMode as serde_core::de::Deserialize>::deseriali` | `0x2bc69c0` | Hip3CrossMarginTradingMode (disabled, reduceOnly, enabled) Deserialize, serde_js (RE-001-i3925-p01-unit-enum-json) | different body: 669 bytes built, 672 in the node |
| `<state_shell::locus::Chain as serde_core::de::Deserialize>::deserialize::<&mut serde_json:` | `0x467f590` | same compiled body as node115-i3920-hip3-de-44a0eb0, but 3 of 19 callee/data ref (RE-001-node115-exact-copy-registration) | different body: 705 bytes built, 684 in the node |
| `<state_shell::locus::Hip3CrossMarginTradingMode as serde_core::de::Deserialize>::deseriali` | `0x44a32a0` | HIP-3 TradingMode JSON decoder (RE-007-node115-dex-registry-identity-batch-6) | different body: 669 bytes built, 720 in the node |
| `<state_shell::base::L1Map<state_shell::base::User, alloc::collections::btree::set::BTreeSe` | `0x2d96820` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2666 bytes built, 1809 in the node |
| `<state_shell::base::L1Map<state_shell::base::User, state_shell::locus::VltRow> as serde_co` | `0x2d8ad00` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2544 bytes built, 1807 in the node |
| `<state_shell::base::L1Map<state_shell::base::User, alloc::collections::btree::set::BTreeSe` | `0x3c9ff30` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2731 bytes built, 1803 in the node |
| `<state_shell::base::L1Map<state_shell::base::User, state_shell::locus::VltRow> as serde_co` | `0x3c9ce80` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2544 bytes built, 1801 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1e33050` | serde_json 1.0.157 _ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$$u (RE-002-node115-deps-wave-requests) | different body: 1192 bytes built, 1304 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x3fcd5d0` | serde_json 1.0.157 _ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$$u (RE-002-node115-deps-wave-requests) | different body: 1239 bytes built, 1351 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1eeeca0` | nothing | different body: 16347 bytes built, 17243 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1ed4320` | serde_json 1.0.152 StrRead deserialize_struct with the derived FeeTracker visito (RE-004-fees-tracker-json-reader) | different body: 16738 bytes built, 17357 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1f4fd20` | <&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de: (RE-010-node115-abci-bole-pool-json) | different body: 9238 bytes built, 14338 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1f77820` | <&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de: (RE-010-i3919-exchange-counter-json) | different body: 2940 bytes built, 5688 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1f8e960` | <&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserial (RE-010-alt-trading-state-json-decoders) | different body: 2660 bytes built, 5818 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x406a900` | serde_json 1.0.154 StrRead deserialize_struct inlining the derived visitor of ha (RE-007-risk-spot-clearinghouse-json) | different body: 16362 bytes built, 17755 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x40ebcb0` | serde_json 1.0.154 StrRead deserialize_struct with the derived FeeTracker visito (RE-004-fees-tracker-readers) | different body: 9075 bytes built, 18596 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x407eed0` | <&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de: (RE-010-node115-abci-bole-pool-json) | different body: 8763 bytes built, 14386 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x40c92d0` | <&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de: (RE-010-i3919-exchange-counter-json) | different body: 3017 bytes built, 5745 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x409c990` | <&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserial (RE-010-alt-trading-state-json-decoders) | different body: 2743 bytes built, 5890 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x3ef1a90` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<alloc::collections::btree::map::IntoIter<state_shell::base::User, alloc::collections::btr` | `0x2447f90` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 766 fixed bytes differ |
| `<alloc::collections::btree::map::IntoIter<state_shell::base::User, u64>>::dying_next` | `0x2445350` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 769 fixed bytes differ |
| `<alloc::collections::btree::map::IntoIter<state_shell::base::User, alloc::collections::btr` | `0x39094e0` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 766 fixed bytes differ |
| `<alloc::collections::btree::map::IntoIter<state_shell::base::User, u64>>::dying_next` | `0x3905690` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | same length, 769 fixed bytes differ |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |
| `<alloc::collections::vec_deque::VecDeque<(state_shell::base::User, alloc::collections::btr` | `0x24fba40` | alloc (rustc-1.95.0-sysroot) drop for an L1Map row layout [stand-in types] (RE-001-node115-alt-l1map-tree-values) | different body: 1933 bytes built, 632 in the node |
| `<alloc::collections::btree::map::IntoIter<state_shell::base::User, alloc::collections::btr` | `0x2481f00` | core (rustc-1.95.0-sysroot, std-only monomorphization; type arguments are a layo (RE-002-node115-hashbrown-residual-folds-link) | same length, 19 fixed bytes differ |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`, `serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-locus-json-readers/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-locus-json-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
