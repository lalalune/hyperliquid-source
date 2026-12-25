# RE-010: node #115 readers of `Exchange` from bytes, MessagePack and JSON (seven functions, 0x185f330 to 0x49da420)

- Component: exchange; dependencies: none. Issues: #3919.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `8a0c3def86`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 7 complete functions of the node (127,295 bytes, 118,988 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x185f330` | 15,510 | main | `derived reader of Exchange (59 elements) from a sequence of bytes: visit_seq over SeqDeserializer<Copied<slice::Iter<u8>>>` |
| `0x199ce60` | 22,950 | main | `MessagePack reader of Exchange: rmp_serde Deserializer::any_inner with the derived visitor (59 elements, array or map)` |
| `0x1f2bd40` | 13,678 | main | `JSON reader of Exchange: serde_json Deserializer<StrRead>::deserialize_struct with the derived visitor (59 elements, array or object)` |
| `0x2fe66b0` | 15,510 | main | `derived reader of Exchange (59 elements) from a sequence of bytes: visit_seq over SeqDeserializer<Copied<slice::Iter<u8>>>` |
| `0x32caf70` | 22,950 | main | `MessagePack reader of Exchange: rmp_serde Deserializer::any_inner with the derived visitor (59 elements, array or map)` |
| `0x40908e0` | 13,747 | second | `JSON reader of Exchange: serde_json Deserializer<StrRead>::deserialize_struct with the derived visitor (59 elements, array or object)` |
| `0x49da420` | 22,950 | main | `MessagePack reader of Exchange: rmp_serde Deserializer::any_inner with the derived visitor (59 elements, array or map)` |

Builds: `main` is `harness/Cargo.toml`, units as in its profile; `second` is `harness/Cargo.toml`, units as in its profile.

## What the functions do

Seven functions, three forms of one derived reader: `struct Exchange with 59 elements`, the root record of the exchange state.

- `0x185f330` and `0x2fe66b0` (15,510 bytes each) read the 59 elements from a string of bytes (`SeqDeserializer` over copied `u8`).
- `0x199ce60`, `0x32caf70` and `0x49da420` (22,950 bytes each) are `rmp_serde`'s `any_inner` with the visitor: they read one MessagePack value and accept an array of 59 elements or a map. The map goes to a function of its own (`0x1850600`, `0x2fd7260`, `0x4827e70`).
- `0x1f2bd40` (13,678 bytes) and `0x40908e0` (13,747 bytes) are `serde_json`'s `deserialize_struct` over a string: an array of 59 elements or an object. The object goes to a function of its own (`0x1d7f620`, `0x3efb050`).

The result has 0x27a8 bytes; word 0 = 2 means an error.

## Observed in the node

- Elements in the order of the key table, the offset of each in the result, and the function that reads it, for each copy. Elements marked "default" may be missing at the end of an array; the others give the error `invalid length`.

| # | Name | Offset | Missing | `0x185f330` | `0x2fe66b0` | `0x199ce60` | `0x32caf70` | `0x49da420` | `0x1f2bd40` | `0x40908e0` |
|---|---|---|---|---|---|---|---|---|---|---|
| 0 | locus | 0x0000 |  | `0x2a8bbc0` | `0x3c2e7e0` | `0x1ac8460` | `0x332c430` | `0x49abeb0` | `0x1f7e100` | `0x4112920` |
| 1 | perp_dexs | 0x1fa0 |  | `0x2896160` | `0x42016d0` | `0x17d6d50` | `0x2f43040` | `0x47baad0` | `0x1e2d1d0` | `0x3fc7310` |
| 2 | spot_books | 0x1fb8 |  | `0x269f090` | `0x3f109c0` | `0x17bd5f0` | `0x2f72ba0` | `0x47a53d0` | `0x1e38090` | `0x3f862c0` |
| 3 | agent_tracker | 0x1fd0 |  | `0x2897680` | `0x3be9ec0` | `0x1a59020` | `0x315a860` | `0x4a92560` | `0x1ed1180` | `0x40b9cd0` |
| 4 | funding_distribute_guard | 0x2638 |  | `0x28958a0` | `0x469b910` | `0x17ecec0` | `0x2f413a0` | `0x47b2fe0` | `0x2895850` | `0x469b8c0` |
| 5 | funding_update_guard | 0x2648 |  | `0x28958a0` | `0x469b910` | `0x17ecec0` | `0x2f413a0` | `0x47b2fe0` | `0x2895850` | `0x469b8c0` |
| 6 | sub_account_tracker | 0x2138 |  | `0x23426a0` | `0x3b6f470` | `0x18b8030` | `0x3045eb0` | `0x4890090` | `0x1d6ddf0` | `0x3ef0ec0` |
| 7 | allowed_liquidators | 0x26c8 |  | `0x2343030` | `0x3b6c0a0` | `0x18b9900` | `0x3043560` | `0x48918c0` | `0x1d70bd0` | `0x3eee590` |
| 8 | bridge2 | 0x0ba0 |  | `0x233dfb0` | `0x3b703a0` | `0x18ba0c0` | `0x3045b30` | `0x488e0b0` | `0x1d70fd0` | `0x3eee6a0` |
| 9 | staking | 0x23e8 |  | `0x2342f40` | `0x3b6a970` | `0x18bd120` | `0x3042f60` | `0x4890af0` | `0x1d71a40` | `0x3eed740` |
| 10 | c_staking | 0x0d88 |  | `0x2340f70` | `0x3b70e40` | `0x18bc270` | `0x30436a0` | `0x4890ee0` | `0x1d6e450` | `0x3eefa70` |
| 11 | funding_err_dur_guard | 0x26e0 |  | `0x233cd90` | `0x3b6b9a0` | `0x1958030` | `0x32a9920` | `0x49eff30` | `0x1d6f790` | `0x3eeec70` |
| 12 | max_order_distance_from_anchor | 0x2700 |  | `0x233e6c0` | `0x3b709c0` | `0x18bbfc0` | `0x3045440` | `0x4890170` | `0x1d72e40` | `0x3eef5e0` |
| 13 | scheduled_freeze_height | 0x10e8 |  | `0x23427f0` | `0x3b6aed0` | `0x18bc560` | `0x3045d90` | `0x488db30` | `0x1d72d00` | `0x3eed8f0` |
| 14 | cancel_aggressive_orders_at_open_interest_cap_guard | 0x2658 |  | `0x233ce20` | `0x3b71230` | `0x18b9d00` | `0x3043d50` | `0x4890d20` | `0x1d70500` | `0x3ef16a0` |
| 15 | last_hlp_cancel_time | 0x2768 |  | `0x2341de0` | `0x3b71a60` | `0x18ba880` | `0x30410d0` | `0x4890bc0` | `0x1d720e0` | `0x3eeecf0` |
| 16 | post_only_until_time | 0x2774 |  | `0x2341de0` | `0x3b71a60` | `0x18ba880` | `0x30410d0` | `0x4890bc0` | `0x1d720e0` | `0x3eeecf0` |
| 17 | post_only_until_height | 0x2708 |  | `0x2340900` | `0x3b6f220` | `0x18bbed0` | `0x3043ef0` | `0x488dc50` | `0x1d70740` | `0x3eeeec0` |
| 18 | spot_twap_tracker | 0x21c8 |  | `0x233d920` | `0x3b6e7b0` | `0x18bb480` | `0x3043400` | `0x488c0d0` | `0x1d6e140` | `0x3eeccf0` |
| 19 | user_to_display_name | 0x2468 |  | `0x23418b0` | `0x3b6c950` | `0x18cccd0` | `0x330d750` | `0x49ec200` | `0x1d6ef40` | `0x3ef0f40` |
| 20 | book_empty_user_states_pruning_guard | 0x2668 |  | `0x233ce20` | `0x3b71230` | `0x18b9d00` | `0x3043d50` | `0x4890d20` | `0x1d70500` | `0x3ef16a0` |
| 21 | user_to_scheduled_cancel | 0x2488 |  | `0x2341630` | `0x3b710c0` | `0x1b42480` | `0x336ff60` | `0x4bac6c0` | `0x1d6e0d0` | `0x3ef0940` |
| 22 | hyperliquidity | 0x24a8 |  | `0x2343760` | `0x3b6c400` | `0x18b9ec0` | `0x3040c10` | `0x488d8b0` | `0x1d72b80` | `0x3eeee40` |
| 23 | spot_disabled | 0x278c |  | `0x2343640` | `0x3b6b160` | `0x18ba6f0` | `0x3040cb0` | `0x488d1c0` | `0x1d708b0` | `0x3ef1130` |
| 24 | prune_agent_idx | 0x2710 |  | `0x2340900` | `0x3b6f220` | `0x18bb9a0` | `0x3044cd0` | `0x488e9a0` | `0x1d6e4e0` | `0x3eedd60` |
| 25 | max_hlp_withdraw_fraction_per_day | 0x2718 |  | `0x233e6c0` | `0x3b709c0` | `0x18bbfc0` | `0x3045440` | `0x4890170` | `0x1d72e40` | `0x3eef5e0` |
| 26 | hlp_start_of_day_account_value | 0x10f8 |  | `0x23407c0` | `0x3b71020` | `0x18ba300` | `0x3044630` | `0x488eca0` | `0x1d6e000` | `0x3ef1040` |
| 27 | pvs | 0x2720 |  | `0x233e620` | `0x3b6d4c0` | `0x18bc1f0` | `0x3042e40` | `0x488fb20` | `0x1d72b00` | `0x3ef03b0` |
| 28 | register_token_gas_auction | 0x1ee0 |  | `0x233ccd0` | `0x3b6e0b0` | `0x18bd3c0` | `0x3043b20` | `0x4890680` | `0x1d71050` | `0x3eecc60` |
| 29 | perp_deploy_gas_auction | 0x1f20 | default | `0x233ccd0` | `0x3b6e0b0` | `0x18bd3c0` | `0x3043b20` | `0x4890680` | `0x1d71050` | `0x3eecc60` |
| 30 | spot_pair_deploy_gas_auction | 0x1f60 |  | `0x233ccd0` | `0x3b6e0b0` | `0x18bd3c0` | `0x3043b20` | `0x4890680` | `0x1d71050` | `0x3eecc60` |
| 31 | hyper_evm | 0x1108 |  | `0x2340c30` | `0x3b70460` | `0x18bd9b0` | `0x3044460` | `0x488d470` | `0x1d71950` | `0x3eef040` |
| 32 | vtg | 0x2220 | default | `0x233f3b0` | `0x3b6f530` | `0x18bc700` | `0x30409b0` | `0x4891470` | `0x1d6ea60` | `0x3eed1e0` |
| 33 | begin_block_logic_guard | 0x2678 |  | `0x233ce20` | `0x3b71230` | `0x18b9d00` | `0x3043d50` | `0x4890d20` | `0x1d70500` | `0x3ef16a0` |
| 34 | user_to_evm_state | 0x24d8 |  | `0x2340db0` | `0x3b6c570` | `0x18c08a0` | `0x3366c00` | `0x4ab9ef0` | `0x1d722e0` | `0x3eed270` |
| 35 | multi_sig_tracker | 0x24f8 |  | `0x233de00` | `0x3b6dbd0` | `0x19cd8d0` | `0x33c1930` | `0x49d5ac0` | `0x1d72a90` | `0x3eefe00` |
| 36 | reserve_accumulators | 0x2518 | default | `0x23432b0` | `0x3b6d430` | `0x1b314d0` | `0x3302c50` | `0x4b8d200` | `0x1d70840` | `0x3eec820` |
| 37 | partial_liquidation_cooldown | 0x1cc0 |  | `0x233fc60` | `0x3b6e670` | `0x18b9110` | `0x3041890` | `0x488fba0` | `0x1d6de70` | `0x3eedae0` |
| 38 | evm_enabled | 0x278d |  | `0x2343640` | `0x3b6b160` | `0x18ba6f0` | `0x3040cb0` | `0x488d1c0` | `0x1d708b0` | `0x3ef1130` |
| 39 | validator_l1_vote_tracker | 0x2538 |  | `0x2341b20` | `0x3b6d060` | `0x18bbd90` | `0x3041030` | `0x488fa80` | `0x1d6ffe0` | `0x3ef14c0` |
| 40 | staking_link_tracker | 0x2580 |  | `0x233f020` | `0x3b712d0` | `0x1bc8620` | `0x3352840` | `0x4bdd5b0` | `0x1d6edd0` | `0x3eef4f0` |
| 41 | action_delayer | 0x25a0 |  | `0x233f200` | `0x3b6e3b0` | `0x18b9050` | `0x3044f70` | `0x488d520` | `0x1d6f810` | `0x3eee720` |
| 42 | default_hip3_limits | 0x2688 |  | `0x23410f0` | `0x3b71660` | `0x18bb200` | `0x3044e60` | `0x488d680` | `0x1d71270` | `0x3eecb60` |
| 43 | hip3_stale_mark_px_guard | 0x26b8 | default | `0x233ce20` | `0x3b71230` | `0x18b9d00` | `0x3043d50` | `0x4890d20` | `0x1d70500` | `0x3ef16a0` |
| 44 | disabled_precompiles | 0x2730 | default | `0x2341fc0` | `0x3b6acf0` | `0x18bc8e0` | `0x3046150` | `0x48916d0` | `0x1d6fd70` | `0x3eee070` |
| 45 | lvt | 0x2780 | default | `0x2341de0` | `0x3b71a60` | `0x18ba880` | `0x30410d0` | `0x4890bc0` | `0x1d720e0` | `0x3eeecf0` |
| 46 | hip3_no_cross | 0x278e | default | `0x2343640` | `0x3b6b160` | `0x18ba6f0` | `0x3040cb0` | `0x488d1c0` | `0x1d708b0` | `0x3ef1130` |
| 47 | initial_usdc_evm_system_balance | 0x2748 | default | `0x233f890` | `0x3b71360` | `0x18bba90` | `0x3043fe0` | `0x488e160` | `0x1d6f940` | `0x3eef3c0` |
| 48 | validator_l1_stream_tracker | 0x1cd0 | default | `0x233f6a0` | `0x3b71710` | `0x18bca10` | `0x3045650` | `0x4890da0` | `0x1d6e250` | `0x3eeefb0` |
| 49 | user_to_evm_to_l1_wei_remaining | 0x2618 | default | `0x2341450` | `0x3b719d0` | `0x198e190` | `0x31e03e0` | `0x4b595c0` | `0x1d72890` | `0x3ef12b0` |
| 50 | dex_abstraction_enabled | 0x278f | default | `0x2343640` | `0x3b6b160` | `0x18ba6f0` | `0x3040cb0` | `0x488d1c0` | `0x1d708b0` | `0x3ef1130` |
| 51 | hil | 0x1d10 | default | `0x233d0c0` | `0x3b6d950` | `0x1bbe3f0` | `0x30b6530` | `0x489a2f0` | `0x1d6f8c0` | `0x3eef340` |
| 52 | oh | 0x2258 | default | `0x233fe60` | `0x3b715d0` | `0x1bb56c0` | `0x3154b50` | `0x4bb0370` | `0x1d70a50` | `0x3ef00a0` |
| 53 | pt | 0x1d38 | default | `0x2342890` | `0x3b6ddc0` | `0x18bcf30` | `0x3040860` | `0x488ebf0` | `0x1d71db0` | `0x3eef950` |
| 54 | pmi | 0x2790 | default | `0x233e930` | `0x3b6f3d0` | `0x18bb820` | `0x3041480` | `0x488e3c0` | `0x1d6e560` | `0x3eee270` |
| 55 | pmn | 0x2750 | default | `0x2340900` | `0x3b6f220` | `0x18bb9a0` | `0x3044cd0` | `0x488e9a0` | `0x1d6e4e0` | `0x3eedd60` |
| 56 | lhvt | 0x2278 |  | `0x23421e0` | `0x3b6e9e0` | `0x18bc420` | `0x30453a0` | `0x4890820` | `0x1d700e0` | `0x3eedce0` |
| 57 | advt | 0x2330 | default | `0x2343340` | `0x3b6f7a0` | `0x18b86a0` | `0x30432a0` | `0x488ea90` | `0x1d72fd0` | `0x3eed460` |
| 58 | msc | 0x1de8 |  | `0x2340540` | `0x3b6c9e0` | `0x18b8740` | `0x3044330` | `0x488f5c0` | `0x1d6f030` | `0x3eed870` |

- Defaults that are not zero or empty: `vtg` is an empty vote tracker with the name "vtg"; `hip3_stale_mark_px_guard` has buckets of 3,000 ms and starts at 1971-01-01 (`0x1567990` turns that date into milliseconds); `lvt` is 1970-01-01; `hip3_no_cross` and `dex_abstraction_enabled` are true; `validator_l1_stream_tracker` comes from `0x3b82e70` (one bucket per day); `hil` is mode "d" with 1,000 depositors; `pt` has 5, 0.01, 0.4 and 0.0008 in its parameter records; `advt` is an empty tracker with the name "advt", a quorum of 2/3 and 10.0.
- Types that must differ, because the node reads or drops them through different functions: the keys of `allowed_liquidators` and of `disabled_precompiles`; the hashes of `lhvt` and of `advt`; `post_only_until_height` on one side and `prune_agent_idx` and `pmn` on the other; `initial_usdc_evm_system_balance` has a JSON reader of its own.
- `hyper_evm` has 0xbb8 bytes here and 0x26d8 in the state in memory (see RE-008-fam-a-order-decoders for the offsets there): every offset after it is 0x1b20 lower in the value that is read.
- `0x40908e0` drops the I/O part of a JSON error through its own function (`0x3f38b20`) and sets up the random keys of an empty hash table in place (`0x5c9fd80`); `0x1f2bd40` drops the whole error code through one call and calls the lazy set-up of the keys (`0x26a0430`).
- Empty hash tables are copied from a constant of 32 bytes: a pointer to 16 bytes 0xff and three zero words. The two halves are loaded separately. The replay binds the address of the constant; its content was read by hand and is equal in all five places.

## Inferred

- Rust names and types. The names of records and fields come from strings of the node; `Wei`, `Address`, `L1Hash` and `AbciDigest` name roles only.
- `unread`: 16 bytes at 0x2758 that no input fills. The harness uses a skipped `OnceCell<u64>`; any type with the same default bytes fits.

## Build devices

- Three crates: `base_shell` (keys, containers, points in time), `state_shell` (the records) and a small program. Two functions of `base_shell` are marked as never inlined (`unix_millis` and the default of `validator_l1_stream_tracker`), because the node calls them through slots.
- Stand-in types for the nested records. They have the size, alignment, unused values (niche) and first field of the node's records, and filler words. Records whose drop is a call in the node have fourteen `Owner` fields, so that their drop glue is a function of the calling unit. Records that consist of containers have these containers with the row sizes of the node.
- Build `main`: `state_shell` with 8 codegen units, the other crates with 16. Build `second`, for `0x40908e0`: `state_shell` with 3 codegen units and the feature `second_copy` of RE-010-node115-locus-json-readers (a second user of the drop of `std::io::Error`, no second user of the sets inside `uaR` of `Locus`, a fee tracker made of containers). With 8 units only the set-up of the random keys differs.
- These devices reproduce what the two units of the node show. They say nothing about which code of the node has the same effect.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 549 referenced symbols: 389 equal body; 136 different body; 11 static or table; 11 same length; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x1bb56c0` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-pair-contexts) | different body: 2380 bytes built, 5316 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x3154b50` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-pair-contexts) | different body: 2380 bytes built, 5316 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<al` | `0x4bb0370` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-pair-contexts) | different body: 2380 bytes built, 5316 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x332c430` | MessagePack reader of Locus: rmp_serde Deserializer::any_inner with the derived  (RE-010-node115-locus-msgpack-readers) | different body: 23802 bytes built, 23645 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x1958030` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-epoch-records) | different body: 5677 bytes built, 5713 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x32a9920` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-008-alt-epoch-records) | different body: 5677 bytes built, 5713 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x49eff30` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-001-i3906-foundation-relocations-wave3) | different body: 5677 bytes built, 5713 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x3352840` | <rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_i (RE-005-node115-serialization-unit-partitions) | different body: 4462 bytes built, 5279 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x1a59020` | AgentTracker MessagePack any_inner with wrapped extra agents (RE-001-agent-seq-180fd00) | different body: 12996 bytes built, 14105 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x315a860` | AgentTracker MessagePack reader with default IndexMap fields (RE-001-node115-agent-map-default) | different body: 12996 bytes built, 13730 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x4a92560` | same compiled body as node115-agent-map-default-315a860, but 29 of 191 callee/da (RE-001-node115-exact-copy-registration) | different body: 12996 bytes built, 13730 in the node |
| `<rmp_serde::decode::Deserializer<rmp_serde::decode::ReadRefReader<[u8]>>>::any_inner::<<st` | `0x33c1930` | MessagePack struct reader of MultiSigTracker family (RE-002-node115-elf-rmp-message-readers) | different body: 4846 bytes built, 4694 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<base_shell::User, state_shell::exchange::EvmU` | `0x187bd10` | core (rustc-1.95.0-sysroot) _ZN4core3ptr199drop_in_place$LT$hl_w20_unb_probe..Ma (RE-001-node115-foundation-fde-twins) | different body: 39 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<base_shell::User, state_shell::exchange::EvmU` | `0x1d94e30` | core (rustc-1.95.0-sysroot) _ZN4core3ptr199drop_in_place$LT$hl_w20_unb_probe..Ma (RE-001-i3906-foundation-relocations-wave3) | different body: 39 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<base_shell::User, state_shell::exchange::EvmU` | `0x4850a10` | core (rustc-1.95.0-sysroot) _ZN4core3ptr199drop_in_place$LT$hl_w20_unb_probe..Ma (RE-002-node115-wave20-iterator-owner-link) | different body: 39 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<base_shell::User, state_shell::exchange::Sche` | `0x187db90` | Rust drop_in_place for L1Map (RE-002-node115-l1map-nested-drops) | different body: 43 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<base_shell::User, state_shell::exchange::Sche` | `0x1d96ce0` | Rust drop_in_place for L1Map (RE-002-node115-l1map-nested-drops) | different body: 43 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<base_shell::User, state_shell::exchange::Sche` | `0x48529b0` | core (rustc-1.95.0-sysroot) _ZN4core3ptr219drop_in_place$LT$hl_w20_unb_probe..De (RE-002-node115-wave20-iterator-owner-link) | different body: 43 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<base_shell::User, state_shell::exchange::Wei>` | `0x18aa9a0` | Rust drop_in_place for L1Map (RE-002-node115-l1map-nested-drops) | different body: 39 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<base_shell::User, state_shell::exchange::Wei>` | `0x1db8220` | Rust drop_in_place for L1Map (RE-002-node115-l1map-nested-drops) | different body: 39 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<base_shell::User, state_shell::exchange::Wei>` | `0x30330f0` | Rust drop_in_place for L1Map (RE-002-node115-l1map-nested-drops) | different body: 39 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<base_shell::User, state_shell::exchange::Wei>` | `0x487e950` | core (rustc-1.95.0-sysroot) _ZN4core3ptr219drop_in_place$LT$hl_w20_unb_probe..Ma (RE-002-node115-wave20-iterator-owner-link) | different body: 39 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<base_shell::User, state_shell::exchange::Wei>` | `0x3f45890` | core (rustc-1.95.0-sysroot) _ZN4core3ptr219drop_in_place$LT$hl_w20_unb_probe..Ma (RE-002-node115-wave20-enum-link) | different body: 39 bytes built, 155 in the node |
| `core::ptr::drop_in_place::<base_shell::L1Map<u64, core::option::Option<state_shell::exchan` | `0x3f3dba0` | exact copy of node115-fp-i3927-w8-drop-vec40-btree-2c9c3f0; every callee and dat (RE-001-node115-exact-copy-registration) | different body: 298 bytes built, 322 in the node |
| `core::ptr::drop_in_place::<core::result::Result<state_shell::exchange::Exchange, rmp_serde` | `0x3017580` | Rust core Result<T, rmp_serde::decode::Error> drop layout (payload unknown) (RE-002-node115-hashbrown-rmp-result-layouts) | same length, 2 fixed bytes differ |
| `core::ptr::drop_in_place::<state_shell::exchange::VoteTrackerInner<state_shell::exchange::` | `0x1894240` | core (rustc 1.95.0) drop_in_place::<(String,L1Map<i64,Droppable<[u64; 33]>>)> [l (RE-002-node115-l1map-result-drop-glue) | different body: 251 bytes built, 136 in the node |
| `core::ptr::drop_in_place::<state_shell::exchange::VoteTrackerInner<state_shell::exchange::` | `0x1da6210` | core (rustc 1.95.0) drop_in_place::<(String,L1Map<i64,Droppable<[u64; 33]>>)> [l (RE-002-node115-l1map-result-drop-glue) | different body: 251 bytes built, 136 in the node |
| `core::ptr::drop_in_place::<state_shell::exchange::VoteTrackerInner<state_shell::exchange::` | `0x301c1a0` | core (rustc 1.95.0) drop_in_place::<(String,L1Map<i64,Droppable<[u64; 33]>>)> [l (RE-002-node115-l1map-result-drop-glue) | different body: 251 bytes built, 136 in the node |
| `core::ptr::drop_in_place::<state_shell::exchange::VoteTrackerInner<state_shell::exchange::` | `0x4868880` | core (rustc 1.95.0) drop_in_place::<(String,L1Map<i64,Droppable<[u64; 33]>>)> [l (RE-002-node115-l1map-result-drop-glue) | different body: 251 bytes built, 136 in the node |
| `core::ptr::drop_in_place::<state_shell::exchange::HashSignatureTracker<state_shell::exchan` | `0x1880160` | exact copy of node115-round-vector-drop-1d93930; every callee and data referent  (RE-001-node115-exact-copy-registration) | different body: 255 bytes built, 383 in the node |
| `core::ptr::drop_in_place::<state_shell::exchange::HashSignatureTracker<state_shell::exchan` | `0x1d98f40` | exact copy of node115-round-vector-drop-1d93930; every callee and data referent  (RE-001-node115-exact-copy-registration) | different body: 255 bytes built, 383 in the node |
| `core::ptr::drop_in_place::<state_shell::exchange::HashSignatureTracker<state_shell::exchan` | `0x4854c20` | ABCI tracker drop_in_place for state +0x2330 (RE-009-abci-tracker-drop) | different body: 255 bytes built, 383 in the node |
| `core::ptr::drop_in_place::<state_shell::exchange::HashSignatureTracker<state_shell::exchan` | `0x187a800` | exact copy of node115-round-vector-drop-1d93930; every callee and data referent  (RE-001-node115-exact-copy-registration) | different body: 255 bytes built, 383 in the node |
| `core::ptr::drop_in_place::<state_shell::exchange::HashSignatureTracker<state_shell::exchan` | `0x1d93930` | core::ptr::drop_in_place layout with header, 104-byte row vector and 24-byte L1M (RE-001-node115-round-vector-drop) | different body: 255 bytes built, 383 in the node |
| `core::ptr::drop_in_place::<state_shell::exchange::HashSignatureTracker<state_shell::exchan` | `0x484f530` | ABCI tracker drop_in_place for state +0x2278 (RE-009-abci-tracker-drop) | different body: 255 bytes built, 383 in the node |
| `core::ptr::drop_in_place::<state_shell::exchange::VoteTrackerInner<state_shell::exchange::` | `0x3f31530` | core (rustc 1.95.0) drop_in_place::<(String,L1Map<i64,Droppable<[u64; 33]>>)> [l (RE-002-node115-l1map-result-drop-glue) | different body: 130 bytes built, 136 in the node |
| `core::ptr::drop_in_place::<base_shell::stream::ValidatorL1StreamTracker>` | `0x30300b0` | core (rustc 1.95.0) drop_in_place::<([u8; 16], node115_base::l1_map::L1Map<K, V> (RE-001-node115-foundation-l1map-drop-variants) | different body: 44 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<base_shell::stream::ValidatorL1StreamTracker>` | `0x3f42ad0` | core (rustc 1.95.0) drop_in_place::<([u8; 16], node115_base::l1_map::L1Map<K, V> (RE-001-node115-foundation-l1map-drop-variants) | different body: 44 bytes built, 171 in the node |
| `core::ptr::drop_in_place::<state_shell::locus::Locus>` | `0x3031ba0` | core drop_in_place of 2976-byte Locus layout (RE-001-node115-locus-drops) | different body: 1379 bytes built, 1299 in the node |
| `core::ptr::drop_in_place::<state_shell::exchange::TwapTracker>` | `0x1881660` | exact copy of node115-nr-w10-5622d10; every callee and data referent is equivale (RE-001-node115-exact-copy-registration) | different body: 253 bytes built, 469 in the node |
| 107 more in `records.json` | | | |

Panic locations in crates that the node builds from its own `z_vendor` copy (`rmp-serde/src/decode.rs`, `serde_core/src/de/value.rs`, `serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-010-node115-exchange-readers/harness/Cargo.toml
python3 -B research/work-items/RE-010-node115-exchange-readers/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
