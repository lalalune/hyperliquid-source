# map readers of the validator staking state (CStaking), copies outside the l1 crate

- Component: staking; dependencies: none. Issues: #3928.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `2cffa5839c`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 3 complete functions of the node (68,125 bytes, 64,556 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x182ac30` | 21,490 | main | `MessagePack map reader of the validator staking state (CStaking), copy at 0x182ac30: derived visit_map` |
| `0x1d793e0` | 25,145 | main | `JSON map reader of the validator staking state (CStaking), copy at 0x1d793e0: derived visit_map` |
| `0x48045b0` | 21,490 | main | `MessagePack map reader of the validator staking state (CStaking), copy at 0x48045b0: derived visit_map` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile.

The derived `visit_map` of the reader of `CStaking` (26 fields) from MessagePack (`0x182ac30`, `0x48045b0`, one compiled body) and from JSON (`0x1d793e0`). The copies
`0x2fb0a00` and `0x3ef45b0` and the fields and defaults are described in
[RE-008-node115-cstaking-map-readers](../RE-008-node115-cstaking-map-readers/). These three replace the unequal rows of RE-008-staking-cstaking-map, of the JSON map
packet and of the state type callees. With them every `visit_map` of this type in the node has an equal body.

**Observed in the node**

* The reader keeps a test for the old value of a field, followed by its drop, for `broadcasters`, `retired_signers`, `user_states`, `pending_withdrawals`,
  `disabled_node_ips` and `validator_to_state`, and has none for `jail_until`, `signer_to_last_manual_unjail_time` and `validator_to_staged_rewards`. In
  `0x2fb0a00` only the first and the fifth of them have it. Sets of validators are walked with `dying_next` in a loop.
* The nested reader `0x1b39270` of `jail_until` is also the reader of the votes in the jail vote tracker (called twice from `0x1c2a830`), and the reader `0x1ac2460` of
  `validator_to_staged_rewards` is also the one of the stakes in the vote record (called twice from `0x1b0a010`). Two types with equal layout would have two
  readers. So the voters of the jail vote tracker have the key type of `jail_until`, not a separate address type, which earlier harnesses used.

**What made them match.** The types above: `jvt` is keyed by `CSigner`, and `L1Map<CValidator, Wei>` also occurs in the value of another map (`ActionTracker`). In the
builds these two changes removed exactly the tests of the three fields. The likely reason: LLVM drops the test when it knows that the drop of the map keeps no pointer to
the field; the drop of an outer map is short enough to be imported by ThinLTO and brings the attributes of the inner map's drop with it. That is an inference from the
import lists of several builds, not something the node shows.

**Build devices.** `walk_set::<CValidator>` takes a set of validators by value; the reader of `L1Map<Hash32, ActionTracker>` provides the second use of
`L1Map<CValidator, Wei>`. The library crate is compiled in 12 units (11 also gives equal code, 14 does not). Two crates, so that the shared readers `any_num` are called
through the GOT. These devices say nothing about which code of the node has the same effect. Fields of `ActionTracker` that the readers do not need are left out.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 158 referenced symbols: 125 equal body; 29 different body; 1 same length; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<cs` | `0x1aa4410` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-010-i3914-l1-shared-content-relocations) | different body: 7990 bytes built, 5984 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<cs` | `0x4bc7760` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-001-i3906-foundation-relocations-wave3) | different body: 7990 bytes built, 5984 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x1ae4f90` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-staking-decoders) | different body: 2637 bytes built, 2900 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x1a48810` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-staking-decoders) | different body: 2818 bytes built, 3109 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x19b8540` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-vote-trackers) | different body: 2031 bytes built, 2269 in the node |
| `core::ptr::drop_in_place::<cstaking_decode::types::EpochTracker<alloc::collections::btree:` | `0x1885960` | exact copy of node115-nr-w11-2c8c360; every callee and data referent is equivale (RE-001-node115-exact-copy-registration) | different body: 137 bytes built, 327 in the node |
| `core::ptr::drop_in_place::<cstaking_decode::types::EpochTracker<alloc::collections::btree:` | `0x1d9de50` | exact copy of node115-nr-w11-2a9f350; every callee and data referent is equivale (RE-001-node115-exact-copy-registration) | different body: 137 bytes built, 327 in the node |
| `core::ptr::drop_in_place::<cstaking_decode::types::EpochTracker<alloc::collections::btree:` | `0x485a2c0` | exact copy of node115-nr-w11-56280c0; every callee and data referent is equivale (RE-001-node115-exact-copy-registration) | different body: 137 bytes built, 327 in the node |
| `<cstaking_decode::types::Wei as serde_core::de::Deserialize>::deserialize::<&mut serde_jso` | `0x26fd6c0` | same compiled body as node115-l1-quantity-json-269de40, but 4 of 40 callee/data  (RE-001-node115-exact-copy-registration) | different body: 1626 bytes built, 1544 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1e34c50` | serde_json 1.0.157 _ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$$u (RE-001-i3906-foundation-relocations-wave5) | different body: 1064 bytes built, 1304 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1e32230` | serde_json StrRead deserialize_seq BTreeSet<User> from CStaking (RE-001-node115-staking-json-peer-sets) | different body: 953 bytes built, 1207 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1e34300` | serde_json StrRead deserialize_seq BTreeSet<NodeIp> from CStaking (RE-001-node115-staking-json-peer-sets) | different body: 743 bytes built, 994 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1e3e040` | serde_json (1.0.154) _ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$ (RE-002-i3929-zforks-vendor-peer-relocations) | different body: 317 bytes built, 316 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1f0c9c0` | serde_json StrRead deserialize_struct EpochTracker over a set (CStaking jailed_s (RE-001-node115-staking-map-closure) | different body: 6435 bytes built, 6826 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1eb1650` | <&mut serde_json::de::Deserializer<R> as serde_core::de::Deserializer>::deserial (RE-010-i3914-l1-shared-content-relocations) | different body: 4580 bytes built, 4083 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1ea05e0` | serde_json StrRead deserialize_struct for PendingWithdrawals (RE-008-staking-pending-json) | different body: 5142 bytes built, 5146 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::CValidator, cstaking_decode::types:` | `0x2d76e10` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave4) | different body: 2571 bytes built, 1736 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::CValidator, cstaking_decode::types:` | `0x2d782d0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave4) | different body: 2672 bytes built, 1801 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::CValidator, cstaking_decode::types:` | `0x2d6d570` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2502 bytes built, 1735 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::User, cstaking_decode::types::Staki` | `0x2d86680` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave4) | different body: 2477 bytes built, 1736 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::Hash32, cstaking_decode::types::Pro` | `0x2d6c060` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2568 bytes built, 1809 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::CSigner, cstaking_decode::types::Re` | `0x2d90e20` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave4) | different body: 2497 bytes built, 1732 in the node |
| `<cstaking_decode::types::L1Map<cstaking_decode::types::CSigner, cstaking_decode::types::Ti` | `0x2d87af0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2327 bytes built, 1735 in the node |
| `<cstaking_decode::types::Duration as serde_core::de::Deserialize>::deserialize::<&mut rmp_` | `0x2787a20` | MessagePack struct reader (RE-002-node115-elf-rmp-struct-readers) | different body: 328 bytes built, 326 in the node |
| `<cstaking_decode::types::Duration as serde_core::de::Deserialize>::deserialize::<&mut rmp_` | `0x5656770` | Duration RMP deserialize entry (marker peek/decode + finite >= 0.0 guard, #3927  (RE-012-i3927-node-runtime-first-party-logic-wave6) | different body: 328 bytes built, 326 in the node |
| `<&mut rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>> as serde_cor` | `0x17ce890` | <&mut rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>> as (RE-008-alt-staking-decoders) | different body: 2675 bytes built, 2548 in the node |
| `<&mut rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>> as serde_cor` | `0x4799e70` | <&mut rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>> as (RE-008-alt-staking-decoders) | different body: 2675 bytes built, 2548 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `cstaking_decode::types::missing::jail_votes` | `0x3c3a010` | staking new_jail_vote_tracker complete function (RE-008-node115-staking-identity-batch-23) | same length, 35 fixed bytes differ |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/decode.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-cstaking-map-readers-first/harness/Cargo.toml
python3 -B research/work-items/RE-008-node115-cstaking-map-readers-first/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
