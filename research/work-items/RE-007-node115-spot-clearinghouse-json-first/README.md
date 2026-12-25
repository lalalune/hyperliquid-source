# RE-007 #3916: JSON reader of SpotClearinghouse, copy 0x1eeeca0

- Component: risk; dependencies: none. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `87a8b0b251`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (17,243 bytes, 16,003 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1eeeca0` | 17,243 | main | `JSON reader of SpotClearinghouse, first band: deserialize_struct with the derived visitor inlined` |

Builds: `main` is `harness/Cargo.toml`, 7 units.

Question: the node has two JSON readers of `struct SpotClearinghouse with 14 elements`. The copy at 0x406a900 was rebuilt by
[RE-007-risk-spot-clearinghouse-json](../RE-007-risk-spot-clearinghouse-json/). Its harness gave 17,707 bytes instead of 17,243
for the copy at 0x1eeeca0. What separates them?

The function reads one record from a JSON object or a JSON array (`serde_json` string reader, `deserialize_struct` with the
derived visitor inlined). It is called twice by the reader of `Locus` (0x1f7e100, field `scl`). A repeated key is an error, an
unknown key is skipped. Nine fields have no default (nine calls of `invalid_length`, the last for field 11), so an array needs at
least its first twelve elements; `pmr` and `soh` may be missing at its end.

| # | field | read by (object) | key absent in an object |
| --- | --- | --- | --- |
| 0 | `meta` | 0x1e54850 | error |
| 1 | `user_states` | 0x1e303c0 | error |
| 2 | `daily_exchange_scaled_and_raw_vlms` | 0x2d809b0 | empty map |
| 3 | `token_to_genesis` | 0x2d7e6d0 | error |
| 4, 5 | `token_to_max_supply`, `token_fees_collected` | 0x2d8bb30 | error |
| 6 | `native_token` | 0x22a3350 | none |
| 7 | `spot_dusting_opted_out_users` | 0x1e33050 | error |
| 8 | `evm_transfer_escrows` | 0x2d65730 | error |
| 9 | `eec` | 0x1ea6cb0 | default value |
| 10 | `eebl` | 0x22a9870 | none |
| 11 | `token_to_pending_evm_contract` | 0x2d73020 | error |
| 12 | `pmr` | 0x2d84360 | empty map |
| 13 | `soh` | 0x1e8c2c0 | default value (0x1d79180) |

## What the differences were

* `pmr` has a type of its own around the map. Its element reader for the array form (0x1d72a10, 116 bytes) takes the map apart
  and builds it again; the one of the plain map in field 11 (0x1d72470, 108 bytes) copies it whole. The error temporaries at
  +0x1378 and +0x3212 then use the stack slot 0x2d8 as in the node; with a plain map these two were the last difference
  (8 bytes). The packet of 0x406a900 matches with a plain map; whether the type fits there as well was not tested.
* Tree drops. The node opens the drops of the user set, of the two token amount maps and of the contract map (loops over
  `IntoIter::dying_next` 0x2447f90, 0x24465c0, 0x244dbc0) and drops the tree of `pmr` through its iterator (0x2481490). It calls
  the drops of the genesis map (0x246f1d0) and of the day map (0x2470e10). A tree type gets the first form when something else
  in the same crate takes it by value.
* The index table of `user_states` is freed by `drop_inner_table` (0x2a34910) with the row layout as arguments. That is
  hashbrown 0.15.2 with the feature `inline-more`; without it the reader is 48 bytes shorter.
* The panic locations name `serde_json/src/read.rs:570:9`, a line of version 1.0.152 (597 in 1.0.154).

## Build devices

The record is read in a small crate of its own (`solo` in `harness/b/src/main.rs`) with 7 codegen units. Five walkers take a user
set, a token set and three maps by value; leaving out any one of them loses the match. Of the unit counts 1 to 8, 10, 12, 14
and 16 only 6 and 7 match; from 8 on the reader has 29,169 bytes. Crate split, walkers and unit count were found by
comparison. They say nothing about the node's own callers or crates.

The harness is a copy of the MIT [JSON state harness](../RE-001-node115-vendored-p05-json-access/harness/) with the
[patch of the packet for 0x406a900](../RE-007-risk-spot-clearinghouse-json/harness.patch), `serde_json` 1.0.152, the type for
`pmr` and another `main.rs`. Field names come from the node's texts. Field types and the names of generic arguments are
inferred from layout and callees.

## Verifier

`verify.py` is the shared template with one change that this packet does not need for a match: an unnamed relocated constant
is compared by the start of its section, as in [RE-010-node115-outcome-tracker-json-first](../RE-010-node115-outcome-tracker-json-first/).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 69 referenced symbols: 51 equal body; 14 different body; 1 same length; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<indexmap::Bucket<p05_json::User, p05_json::book::SpotUserState>` | `0x22fa010` | core drop_in_place SpotUserState in indexmap bucket (RE-007-risk-spot-clearinghouse-drop) | different body: 154 bytes built, 266 in the node |
| `core::ptr::drop_in_place::<p05_json::oracle_hip3::SettledOutcomeHistory>` | `0x1d927d0` | core drop_in_place SettledOutcomeHistory (RE-007-risk-spot-cleanup-placements) | different body: 755 bytes built, 712 in the node |
| `core::ptr::drop_in_place::<p05_json::spot_evm::SpotMeta>` | `0x1dabe80` | core::ptr::drop_in_place::<fam_a_decode::spot_evm::SpotMeta> (RE-010-i3919-exchange-state-readers) | different body: 1796 bytes built, 1908 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1e33050` | serde_json 1.0.157 _ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$$u (RE-002-node115-deps-wave-requests) | different body: 1064 bytes built, 1304 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1e8c2c0` | JSON reader of SettledOutcomeHistory, first band: deserialize_struct with the de (RE-010-node115-settled-history-json-first) | different body: 10648 bytes built, 10509 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1e54850` | <&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de: (RE-010-i3919-exchange-state-readers) | different body: 18279 bytes built, 18247 in the node |
| `<p05_json::L1Map<p05_json::User, p05_json::L1Map<p05_json::Token, p05_json::Wei>> as serde` | `0x2d65730` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2645 bytes built, 1801 in the node |
| `<p05_json::L1Map<p05_json::User, alloc::collections::btree::set::BTreeSet<p05_json::Token>` | `0x2d84360` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2971 bytes built, 1809 in the node |
| `<p05_json::L1Map<p05_json::Token, p05_json::Wei> as serde_core::de::Deserialize>::deserial` | `0x2d8bb30` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2342 bytes built, 1735 in the node |
| `<p05_json::L1Map<p05_json::Token, p05_json::exch::TokenGenesis> as serde_core::de::Deseria` | `0x2d7e6d0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2577 bytes built, 1809 in the node |
| `<p05_json::L1Map<p05_json::Token, p05_json::small::EvmContract> as serde_core::de::Deseria` | `0x2d73020` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-i3906-foundation-relocations-wave3) | different body: 2270 bytes built, 1735 in the node |
| `<p05_json::L1Map<p05_json::exch::Date, p05_json::book::AddCrossScaledVlm> as serde_core::d` | `0x2d809b0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-node115-foundation-small-map-json-wave4) | different body: 2314 bytes built, 1736 in the node |
| `<core::option::Option<p05_json::votes::EvmEscrowLimits> as serde_core::de::Deserialize>::d` | `0x22a9870` | serde_core::de::impls::<impl serde_core::de::Deserialize for core::option::Optio (RE-010-alt-trading-state-json-decoders) | same length, 1 fixed bytes differ |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`hashbrown-0.15.2/src/raw/mod.rs`, `serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-spot-clearinghouse-json-first/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-spot-clearinghouse-json-first/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
