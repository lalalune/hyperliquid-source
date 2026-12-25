# RE-010: node #115 MessagePack readers of `Locus` at 0x1ac8460, 0x49abeb0 and 0x332c430

- Component: exchange; dependencies: none. Issues: #3919.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `a03e2f2700`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (71,249 bytes, 67,101 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1ac8460` | 23,802 | main | `MessagePack reader of Locus: rmp_serde Deserializer::any_inner with the derived visitor (16 fields, map or array)` |
| `0x332c430` | 23,645 | fees | `MessagePack reader of Locus: rmp_serde Deserializer::any_inner with the derived visitor (16 fields, map or array)` |
| `0x49abeb0` | 23,802 | main | `MessagePack reader of Locus: rmp_serde Deserializer::any_inner with the derived visitor (16 fields, map or array)` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile; `fees` is `harness/Cargo.toml`, units as in its profile.

## What the functions do

Three copies of one function (23,802, 23,802 and 23,645 bytes): `rmp_serde::decode::Deserializer::any_inner` with the derived visitor of the first exchange state record, `struct Locus with 16 elements`. It accepts a MessagePack map with text or integer keys, or an array of 16 elements. A byte string goes to a sequence visitor (`0x183c570`, `0x4814850`, `0x2fc21d0`) and every other marker to the visitor's error functions.

## Observed in the node

- Fields in the order of the key table, the function that reads the value in the map form for each copy, and the offset in the 0xba0-byte result (tag 2 in the first word means an error):

| # | Name | Read by (0x1ac8460) | Read by (0x332c430) | Read by (0x49abeb0) | Offset | Bytes |
|---|---|---|---|---|---|---|
| 0 | ctx | `0x1b3e730` | `0x30d1c60` | `0x4975380` | 0x000 | 0x80 |
| 1 | cls | `0x17cf290` | `0x2f4d3e0` | `0x47c10f0` | 0x7c0 | 0x18 |
| 2 | scl | `0x197a6c0` | `0x31b5450` | `0x4915f50` | 0x080 | 0x5f0 |
| 3 | ftr | `0x1c0f1a0` | `0x3393070` | `0x4a95b10` | 0x7d8 | 0x190 |
| 4 | ust | `0x19742d0` | `0x30afe30` | `0x4bf6d30` | 0x968 | 0x48 |
| 5 | chn | `0x17b6a40` | `0x2f35c20` | `0x478c610` | 0xb9a | 0x1 |
| 6 | pdl | `0x26328c0` | `0x37ce740` | `0x586a170` | 0xb98 | 0x1 |
| 7 | uaR | `0x1a93c90` | `0x32da770` | `0x4af5460` | 0x9f8 | 0x20 |
| 8 | blp | `0x1b1c130` | `0x3309630` | `0x495bae0` | 0x670 | 0x150 |
| 9 | qus | `0x1a391d0` | `0x325ec80` | `0x4af3450` | 0xb78 | 0x18 |
| 10 | ctr | `0x1bfd160` | `0x32a1740` | `0x4b9c390` | 0xa78 | 0x100 |
| 11 | uac | `0x19f4d70` | `0x3292600` | `0x4b92e10` | 0x9b0 | 0x48 |
| 12 | vlt | `0x1972980` | `0x31b4c30` | `0x49fdae0` | 0xa18 | 0x20 |
| 13 | hcm | `0x17b64e0` | `0x2f3afc0` | `0x47914c0` | 0xb99 | 0x1 |
| 14 | pmu | `0x14b7aa0` | `0x14b7aa0` | `0x14b7aa0` | 0xb90 | 0x8 |
| 15 | msc | `0x19664b0` | `0x328f250` | `0x48f2e00` | 0xa38 | 0x40 |

- Unknown keys are skipped by the reader of ignored values. A key that occurs twice and a missing field are errors, except that `uaR` and `msc` have a default. The default of `msc` is zero apart from an empty ring and the float 0.4.
- In the map form the old value of `scl` is tested and dropped before the new one is stored; for `blp` this test is gone. `0x1ac8460` and `0x49abeb0` also test `ftr`, `0x332c430` does not. That is the only difference in behaviour, and it cannot be seen from outside, because a second key is refused before.
- `0x1ac8460` and `0x49abeb0` differ only in the addresses they refer to.

## Inferred

- Rust names and types; `Locus`, `SpotClearinghouse` and the other record names come from strings.
- One call after the last element, which can unwind as far as rustc knows and which LLVM removes: see RE-010-node115-locus-byte-visitor. The harness models it by the zero-sized skipped field `tail`.

## Build devices

- The readers are in a library crate, `state_shell`. rustc gives never-inlined generic functions of a library default visibility, so `any_num` is called through a slot as in the node; in a program crate the call is direct. `.cargo/config.toml` selects the name scheme with type arguments, so that the functions can be named.
- 8 codegen units for `state_shell` (16 give the same body).
- Stand-in types for the nested records. They have the size, alignment, unused values (niche) and first field of the node's records, and filler words. `scl`, `ftr`, the rows of `cls` and of `vlt` have fourteen `Owner` fields, so that their drop glue is a function of the calling unit with a direct call, as in the node. `blp` has three containers with the row sizes of the node's drop `0x189f080`: with them LLVM learns that its drop keeps no pointer and removes the test of the old value. The feature `fees_drop_known` (build `fees`, for `0x332c430`) gives `ftr` the same shape.
- `walk` takes the trees apart by value. Without a second user, `dying_next` of each map is inlined into the drop and the cost of the drop changes.
- `run` reads an ignored value in the module of the record, so that the flag argument of its reader stays.

## Open

`0x1f7e100` and `0x4112920`, the JSON forms, are not equal yet and not claimed here. What the real drop of `ftr` contains that LLVM knows in one unit and not in the other two is not known.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 184 referenced symbols: 128 equal body; 51 different body; 2 same length; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x1a391d0` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-staking-decoders) | different body: 2855 bytes built, 3109 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x4af3450` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-global-votes) | different body: 2855 bytes built, 2818 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x325ec80` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-staking-decoders) | different body: 2855 bytes built, 3109 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x197a6c0` | rmp-serde 1.3.0 any_inner SpotClearinghouse visitor (RE-007-risk-spot-clearinghouse-dispatch) | different body: 19149 bytes built, 17315 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x4915f50` | same compiled body as node115-risk-spot-clearinghouse-dispatch-197a6c0, but 47 o (RE-001-node115-exact-copy-registration) | different body: 19149 bytes built, 17315 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x1c0f1a0` | same compiled body as node115-l1-fee-tracker-4a95b10, but 26 of 241 callee/data  (RE-001-node115-exact-copy-registration) | different body: 20058 bytes built, 14259 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x4a95b10` | rmp-serde 1.3.0 any_inner over FeeTracker (RE-001-node115-l1-fee-tracker) | different body: 20058 bytes built, 14259 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x1b1c130` | nothing | different body: 9465 bytes built, 16670 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x495bae0` | nothing | different body: 9465 bytes built, 16670 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x1bfd160` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-pair-contexts) | different body: 6944 bytes built, 9458 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x4b9c390` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-pair-contexts) | different body: 6944 bytes built, 9458 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x1b3e730` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-global-votes) | different body: 6608 bytes built, 8839 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x4975380` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-global-votes) | different body: 6608 bytes built, 8839 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x19664b0` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-walked-map-decoders) | different body: 8444 bytes built, 8435 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x48f2e00` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-walked-map-decoders) | different body: 8444 bytes built, 8435 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x31b5450` | rmp-serde 1.3.0 any_inner SpotClearinghouse visitor (RE-007-risk-spot-clearinghouse-dispatch) | different body: 19149 bytes built, 17384 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x3393070` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-002-node115-serde-family-b) | different body: 11803 bytes built, 14082 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x3309630` | nothing | different body: 9527 bytes built, 16670 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x32a1740` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-pair-contexts) | different body: 6944 bytes built, 9458 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x30d1c60` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-global-votes) | different body: 6608 bytes built, 8839 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x328f250` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-walked-map-decoders) | different body: 8444 bytes built, 8435 in the node |
| `core::ptr::drop_in_place::<core::result::Result<state_shell::locus::Locus, rmp_serde::deco` | `0x300d6f0` | Rust core Result<T, rmp_serde::decode::Error> drop layout (payload unknown) (RE-002-node115-hashbrown-rmp-result-layouts) | same length, 2 fixed bytes differ |
| `core::ptr::drop_in_place::<state_shell::base::L1Map<state_shell::base::User, alloc::collec` | `0x188d7f0` | core (rustc-1.95.0-sysroot) drop_in_place for an L1Map row layout [stand-in type (RE-001-node115-alt-l1map-ops) | different body: 110 bytes built, 202 in the node |
| `core::ptr::drop_in_place::<state_shell::base::L1Map<state_shell::base::User, alloc::collec` | `0x48620a0` | core (rustc-1.95.0-sysroot) drop_in_place for an L1Map row layout [stand-in type (RE-001-node115-alt-l1map-ops) | different body: 110 bytes built, 202 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::FeeTracker>` | `0x18a1370` | same compiled body as node115-l1-tracker-drop-4875820, but 4 of 38 callee/data r (RE-001-node115-exact-copy-registration) | different body: 379 bytes built, 1409 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::FeeTracker>` | `0x4875820` | core::ptr::drop_in_place::<FeeTracker> (RE-001-node115-l1-tracker-drop) | different body: 379 bytes built, 1409 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::SpotClearinghouse>` | `0x18a7e30` | core drop_in_place SpotClearinghouse (RE-007-risk-spot-clearinghouse-drop) | different body: 379 bytes built, 1730 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::SpotClearinghouse>` | `0x487be40` | same compiled body as node115-risk-spot-cleanup-placements-1db5790, but 7 of 49  (RE-001-node115-exact-copy-registration) | different body: 379 bytes built, 1730 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::Locus>` | `0x18a9570` | Locus destructor with uaR set values, exchange state (RE-010-i3919-exchange-locus-drop) | different body: 1299 bytes built, 1379 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::Locus>` | `0x487d520` | Locus destructor with uaR set values, exchange state (RE-010-i3919-exchange-locus-drop) | different body: 1299 bytes built, 1379 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::BolePool>` | `0x189f080` | core::ptr::drop_in_place::<alt_state_decode::fam::BolePool> (RE-001-node115-bole-pool-drops) | different body: 872 bytes built, 619 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::BolePool>` | `0x4873230` | core::ptr::drop_in_place::<alt_state_decode::fam::BolePool> (RE-001-node115-bole-pool-drops) | different body: 872 bytes built, 619 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::FeeTracker>` | `0x3029470` | exact copy of node115-fees-tracker-drop-3f3c160; every callee and data referent  (RE-001-node115-exact-copy-registration) | different body: 872 bytes built, 1491 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::SpotClearinghouse>` | `0x30306c0` | core drop_in_place SpotClearinghouse (RE-007-risk-spot-clearinghouse-dispatch) | different body: 379 bytes built, 1642 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::BolePool>` | `0x3026f50` | core::ptr::drop_in_place::<alt_state_decode::fam::BolePool> (RE-001-node115-bole-pool-drops) | different body: 872 bytes built, 619 in the node |
| `core::ptr::drop_in_place::<rmp_serde::decode::Error>` | `0x30273d0` | rmp-serde 1.3.0 _ZN4core3ptr45drop_in_place$LT$rmp_serde..decode..Error$GT$17h32 (RE-002-node115-rmp-cleanup-link) | same length, 2 fixed bytes differ |
| `<<state_shell::locus::Locus as serde_core::de::Deserialize>::deserialize::__Visitor as ser` | `0x183c570` | Locus MessagePack byte visitor with Clearinghouses cleanup (RE-010-i3919-exchange-locus-bin-cleanup) | different body: 5094 bytes built, 743 in the node |
| `<<state_shell::locus::Locus as serde_core::de::Deserialize>::deserialize::__Visitor as ser` | `0x4814850` | Locus MessagePack byte sequence rejection (RE-010-i3919-exchange-bin-visitors) | different body: 5094 bytes built, 225 in the node |
| `<&mut rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>> as serde_cor` | `0x17b6a40` | <&mut rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>> as (RE-008-alt-staking-decoders) | different body: 480 bytes built, 534 in the node |
| `<&mut rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>> as serde_cor` | `0x478c610` | <&mut rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>> as (RE-008-alt-staking-decoders) | different body: 480 bytes built, 534 in the node |
| 13 more in `records.json` | | | |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/decode.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-locus-msgpack-readers/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-locus-msgpack-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
