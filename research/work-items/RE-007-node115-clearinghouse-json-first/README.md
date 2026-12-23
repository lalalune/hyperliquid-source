# RE-007 #3916: JSON reader of Clearinghouse, copy 0x1f5e410

- Component: risk; dependencies: none. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `07c559464f`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (19,132 bytes, 17,702 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x1f5e410` | 19,132 | main | `JSON reader of Clearinghouse, first band: deserialize_struct with the derived visitor inlined` |

Builds: `main` is `harness/Cargo.toml`, 6 units.

Question: the node reads `struct Clearinghouse with 19 elements` from JSON in two places, 0x1f5e410 and 0x407a530. The harness of
[RE-007-risk-spot-clearinghouse-json](../RE-007-risk-spot-clearinghouse-json/) gave 18,711 bytes instead of 19,132 for the first.
What separates them?

The function reads one record from a JSON object or a JSON array (`serde_json` string reader, `deserialize_struct` with the
derived visitor inlined). Its caller is the list reader 0x267d5e0. A repeated key is an error, an unknown key is skipped. Three
fields have a default. An array needs at least its first eighteen elements; `znfn` may be missing at its end.

| # | field | read by (object) | key absent in an object |
| --- | --- | --- | --- |
| 0 | `meta` | 0x1effb60 | error |
| 1 | `user_states` | 0x1e6eae0 | error |
| 2 | `oracle` | 0x1f09a80 | error |
| 3 | `total_net_deposit` | 0x25df3b0 | error |
| 4 | `total_non_bridge_deposit` | 0x25decf0 | error |
| 5 | `perform_auto_deleveraging` | 0x1e3e5e0 | error |
| 6 | `adl_shortfall_remaining` | 0x25decf0 | error |
| 7 | `bridge2_withdraw_fee` | 0x25e0210 | error |
| 8 | `daily_exchange_scaled_and_raw_vlms` | 0x2d809b0 | empty map |
| 9 | `halted_assets` | 0x1e2c470 | error |
| 10 | `override_max_signed_distances_from_oracle` | 0x2d858a0 | error |
| 11 | `max_withdraw_leverage` | 0x1e23ec0 | error |
| 12 | `last_set_global_time` | 0x1e3e040 | error |
| 13 | `lnsgt` | 0x1e3e040 | default time |
| 14 | `usdc_ntl_scale` | 0x1f9daa0 | error |
| 15, 16 | `isolated_external`, `isolated_oracle` | 0x2d858a0 | error |
| 17 | `moh` | 0x2bc2ec0 | error |
| 18 | `znfn` | 0x25decf0 | zero |

## What the differences were

* `moh` (`MainOrHip3`) has 304 bytes, the whole record 0x510. The JSON harness had an older guess of the `Hip3` variant with 400
  bytes; the code then has the same 3,369 instructions but other copy lengths and stack offsets. The layout that fits is the one
  of the MessagePack reader in
  [RE-007-node115-dex-registry-identity-batch-10](../RE-007-node115-dex-registry-identity-batch-10/): a boxed schema, an optional
  `ss` and a sixth field `df`.
* Tree drops. The node opens the drops of the three maps from asset to number and of `halted_assets` (loops over
  `IntoIter::dying_next` 0x24465c0 and 0x2444c50) and calls the drop of the day map (0x2470e10). A tree type gets the first form
  when something else in the same crate takes it by value.
* The panic locations name `serde_json/src/read.rs:570:9`, a line of version 1.0.152 (597 in 1.0.154).

## Build devices

The record is read in a small crate of its own (`solo` in `harness/b/src/main.rs`) with 6 codegen units. Two walkers take an
asset set and an asset map by value; without either of them the code differs. Of the unit counts 1 to 8, 10, 12, 14 and 16 only
3, 6 and 7 match. Crate split, walkers and unit count were found by comparison. They say nothing about the node's own callers
or crates.

The harness is a copy of the MIT [JSON state harness](../RE-001-node115-vendored-p05-json-access/harness/) with the
[patch of the packet for 0x406a900](../RE-007-risk-spot-clearinghouse-json/harness.patch), `serde_json` 1.0.152, the types named
above and another `main.rs`. Field names come from the node's texts. Field types and the names of generic arguments are inferred
from layout and callees.

## Verifier

`verify.py` is the shared template with one change that this packet does not need for a match: an unnamed relocated constant
is compared by the start of its section, as in [RE-010-node115-outcome-tracker-json-first](../RE-010-node115-outcome-tracker-json-first/).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 55 referenced symbols: 35 equal body; 16 different body; 1 same length; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<p05_json::oracle_hip3::MainOrHip3>` | `0x1dab460` | core::ptr::drop_in_place::<alt_state_decode::dex::MainOrHip3> [body matched at 3 (RE-007-node115-dex-registry-identity-batch-10) | different body: 767 bytes built, 863 in the node |
| `core::ptr::drop_in_place::<p05_json::oracle_hip3::Oracle>` | `0x1db20b0` | exact copy of node115-nr-w11-5639a00; every callee and data referent is equivale (RE-001-node115-exact-copy-registration) | different body: 498 bytes built, 737 in the node |
| `core::ptr::drop_in_place::<p05_json::trackers::UserStates>` | `0x1db2540` | core::ptr::drop_in_place::<fam_a_decode::trackers::UserStates> (RE-010-i3919-exchange-state-readers) | different body: 632 bytes built, 861 in the node |
| `core::ptr::drop_in_place::<p05_json::trackers::PerpMeta>` | `0x1dabd60` | core::ptr::drop_in_place, type not identified: 10 of 10 references agree (RE-002-node115-harness-rematch-05) | different body: 284 bytes built, 286 in the node |
| `<p05_json::Ntl as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deseria` | `0x25decf0` | exact copy of node115-l1-quantity-json-25de660; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 1626 bytes built, 1544 in the node |
| `<p05_json::UsdcNtl as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Des` | `0x25e0210` | exact copy of node115-l1-quantity-json-25e08a0; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 1626 bytes built, 1544 in the node |
| `<p05_json::Ntli as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deseri` | `0x25df3b0` | NtliPriv JSON quantity reader via (RE-001-node115-l1-quantity-json) | different body: 1549 bytes built, 1542 in the node |
| `<p05_json::oracle_hip3::MainOrHip3 as serde_core::de::Deserialize>::deserialize::<&mut ser` | `0x2bc2ec0` | MainOrHip3 JSON dispatcher, by-reference error cleanup (RE-010-dex-hip3-dispatch) | same length, 1 fixed bytes differ |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1e2c470` | serde_json (1.0.154) _ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$ (RE-002-node115-thinlto-external-slots-link) | different body: 824 bytes built, 1001 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1e3e040` | serde_json (1.0.154) _ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$ (RE-002-i3929-zforks-vendor-peer-relocations) | different body: 317 bytes built, 316 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1f09a80` | nothing | different body: 10447 bytes built, 12082 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1effb60` | assets PerpMeta serde_json StrRead first decoder (RE-004-i3908-assets-json-struct-readers-wave2a) | different body: 7458 bytes built, 7485 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x1e6eae0` | nothing | different body: 10999 bytes built, 11030 in the node |
| `<p05_json::L1Map<p05_json::exch::Date, p05_json::book::AddCrossScaledVlm> as serde_core::d` | `0x2d809b0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-node115-foundation-small-map-json-wave4) | different body: 2314 bytes built, 1736 in the node |
| `<p05_json::L1Map<p05_json::exch::Perp, f64> as serde_core::de::Deserialize>::deserialize::` | `0x2d858a0` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2325 bytes built, 1735 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x1d75420` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-clearinghouse-json-first/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-clearinghouse-json-first/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
