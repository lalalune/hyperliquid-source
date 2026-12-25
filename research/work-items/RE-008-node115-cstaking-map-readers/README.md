# map readers of the validator staking state (CStaking)

- Component: staking; dependencies: none. Issues: #3928.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `2cffa5839c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 2 complete functions of the node (45,238 bytes, 42,829 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x2fb0a00` | 21,580 | main | `MessagePack map reader of the validator staking state (CStaking), copy at 0x2fb0a00: derived visit_map` |
| `0x3ef45b0` | 23,658 | main | `JSON map reader of the validator staking state (CStaking), copy at 0x3ef45b0: derived visit_map` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

`CStaking` has 26 fields. Both functions are the derived `visit_map` of its reader: they take a map, compare every key with the field names, refuse a repeated
field by name, skip unknown keys, and then fill or refuse the fields that were absent. `0x2fb0a00` reads MessagePack (`rmp_serde` 1.3.0, borrowed byte slice),
`0x3ef45b0` reads JSON (`serde_json` 1.0.152, `StrRead`). They replace the unequal rows of RE-008-staking-cstaking-map and of the state type callees.

**Observed in the node**

* Field names, their order and the 17 fields that are refused when absent. `jvt`, `retired_signers`, `native_token_reserve`, `disabled_validators`,
  `disabled_node_ips`, `validator_to_state`, `lsc`, `gms` and `vms` have defaults: `lsc` 1970-01-01T00:00:00, `gms` 86,400 s, `vms` 864,000 s; the default of
  `jvt` is the call to `0x3c3a010`.
* Rows of `proposals` are 0xa0 bytes. A key of 32 bytes in front of the 0x80-byte proposal gives that, an address key gives 0x98 bytes. This was one of three
  corrections to the types of the earlier harnesses.
* `jvt` is read with `any_inner` directly. The tracker is therefore a plain struct of three fields here, not a newtype around one, which would go through
  `deserialize_newtype_struct`.
* The MessagePack copy hands the address of an `io::Error` to its drop (`0x3025e80`).

**How the drops of the old values depend on other code.** The reader drops the old value of a field before it stores the new one. LLVM removes that drop when it can
see that the field is still empty, and for that it must know that no earlier call kept a pointer to the field. It knows this for a map only when the body of
`BTreeMap::drop` was imported into the unit of the reader, and ThinLTO imports a function of at most 100 instructions. The drop is that short when
`IntoIter::dying_next` has a second caller, that is, when some code of the crate also takes the map by value. In both functions this is so for the maps
`jail_until`, `signer_to_last_manual_unjail_time`, `retired_signers`, `validator_to_staged_rewards`, `user_states`, `validator_to_state` and the maps of
`pending_withdrawals`, and for sets of validators; it is not so for `broadcasters` and `disabled_node_ips`, whose old values are dropped with a test.
The same maps are walked inline (`dying_next` in a loop) at the end of the reader. So the bytes tell which maps the crate of the reader takes apart by value.

**Build devices.** The features `w0`, `w6` to `w12` of `harness/l` iterate those maps by value and stand for the unknown code that does so in the node. `a0` takes the
address of the drop of `io::Error` in the unit of the MessagePack reader, `a1` uses it in the unit of the JSON reader. The library crate is compiled in 12 units.
Of the counts tried with these features (4, 9, 10, 11, 12, 14, 16), only 12 keeps the test for `broadcasters` and `disabled_node_ips`. The library is a crate of its own so that the shared readers `any_num` are called through the GOT, as in the
node. Other features (`f0` to `f7`, `o0` to `o4`, `u0` to `u2`, `j1` to `j3`, other `w`) are not used by these builds.

**Open.** The other copies `0x182ac30`, `0x48045b0` (MessagePack, 21,490 bytes) and `0x1d793e0` (JSON, 25,145 bytes) are not claimed. There the maps with 48- and
56-byte rows keep the test and the two maps with 32-byte rows do not.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 104 referenced symbols: 74 equal body; 26 different body; 1 same length; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<cs` | `0x31c5780` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-010-i3914-l1-shared-content-relocations) | different body: 7990 bytes built, 5984 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x30850b0` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-staking-decoders) | different body: 2637 bytes built, 2900 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x320a8e0` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-staking-decoders) | different body: 2818 bytes built, 3109 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x3318be0` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-vote-trackers) | different body: 2031 bytes built, 2269 in the node |
| `core::ptr::drop_in_place::<cstaking_decode::types::Delegations>` | `0x302bb60` | core::ptr::drop_in_place::<p05_json::Delegations> (RE-001-node115-seven-cleanup) | different body: 229 bytes built, 446 in the node |
| `core::ptr::drop_in_place::<cstaking_decode::types::Delegations>` | `0x3f3e810` | core::ptr::drop_in_place::<p05_json::Delegations> (RE-001-node115-seven-cleanup) | different body: 229 bytes built, 446 in the node |
| `<cstaking_decode::types::Wei as serde_core::de::Deserialize>::deserialize::<&mut serde_jso` | `0x434eb30` | alt_trading_json_w2::exch::_::<impl serde_core::de::Deserialize for alt_trading_ (RE-002-node115-harness-rematch-01) | different body: 1626 bytes built, 1374 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x3fc2a10` | serde_json 1.0.157 _ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$$u (RE-001-i3906-foundation-relocations-wave5) | different body: 1111 bytes built, 1351 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x3fbfd40` | serde_json StrRead deserialize_seq BTreeSet<User> from CStaking (RE-001-node115-staking-json-peer-sets) | different body: 1000 bytes built, 1247 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x3fc25f0` | serde_json StrRead deserialize_seq BTreeSet<NodeIp> from CStaking (RE-001-node115-staking-json-peer-sets) | different body: 790 bytes built, 1041 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x3fd2100` | serde_json (1.0.154) _ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$ (RE-002-i3929-zforks-vendor-peer-relocations) | different body: 317 bytes built, 316 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x40c4210` | <&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserial (RE-010-alt-trading-state-json-decoders) | different body: 4581 bytes built, 4106 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x404af50` | serde_json 1.0.154 StrRead deserialize_struct inlining the derived visitor of ha (RE-001-node115-foundation-p07-json-second-band) | different body: 4474 bytes built, 4875 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::CValidator, cstaking_decode::types:` | `0x3cafff0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2552 bytes built, 1733 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::CValidator, cstaking_decode::types:` | `0x3c748b0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2656 bytes built, 1795 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::CValidator, cstaking_decode::types:` | `0x3c70ab0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2499 bytes built, 1729 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::User, cstaking_decode::types::Staki` | `0x3c6f5c0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2442 bytes built, 1733 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::Hash32, cstaking_decode::types::Pro` | `0x3ca8230` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2568 bytes built, 1803 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::CSigner, cstaking_decode::types::Re` | `0x3c7f090` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2444 bytes built, 1729 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::CSigner, cstaking_decode::types::Ti` | `0x3c8c830` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave4) | different body: 2361 bytes built, 1729 in the node |
| `<cstaking_decode::types::Duration as serde_core::de::Deserialize>::deserialize::<&mut rmp_` | `0x46f3cb0` | MessagePack struct reader (RE-002-node115-elf-rmp-struct-readers) | different body: 328 bytes built, 326 in the node |
| `<&mut rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>> as serde_cor` | `0x2f6fa30` | <&mut rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>> as (RE-008-alt-staking-decoders) | different body: 2675 bytes built, 2548 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x3ef1a90` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `cstaking_decode::types::missing::jail_votes` | `0x3c3a010` | staking new_jail_vote_tracker complete function (RE-008-node115-staking-identity-batch-23) | same length, 35 fixed bytes differ |
| `<alloc::collections::btree::map::BTreeMap<cstaking_decode::types::Hash32, cstaking_decode:` | `0x3931ce0` | alloc::collections::btree::map::BTreeMap::drop (RE-002-node115-hashbrown-tree-drops-qualified) | different body: 298 bytes built, 201 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |
| `<alloc::collections::vec_deque::VecDeque<(cstaking_decode::types::Hash32, cstaking_decode:` | `0x458eed0` | alloc (rustc-1.95.0-sysroot) drop for an L1Map row layout [stand-in types] (RE-001-node115-alt-l1map-library) | different body: 533 bytes built, 281 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/decode.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-cstaking-map-readers/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-cstaking-map-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
