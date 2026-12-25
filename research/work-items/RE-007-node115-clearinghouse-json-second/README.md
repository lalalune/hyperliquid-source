# RE-007 #3916: JSON reader of Clearinghouse, copy 0x407a530

- Component: risk; dependencies: none. Issues: #3916.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `49fc80063e`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 1 complete function of the node (18,835 bytes, 17,386 equal without masking) equals functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x407a530` | 18,835 | main | `JSON reader of Clearinghouse, second band: deserialize_struct with the derived visitor inlined` |

Builds: `main` is `harness/Cargo.toml`, 3 units.

Question: the node reads `struct Clearinghouse with 19 elements` from JSON in two places. Copy 0x1f5e410 is rebuilt in
[RE-007-node115-clearinghouse-json-first](../RE-007-node115-clearinghouse-json-first/). Is 0x407a530 (18,835 bytes, caller 0x38b1700)
the same source, and what makes it 297 bytes shorter?

It is the same source: the types, their field order, the texts and the defaults are those of the first copy (three fields have a
default, an array needs its first eighteen elements). Only the surrounding crate differs.

| # | field | read by |
| --- | --- | --- |
| 0 | `meta` | 0x4021c60 |
| 1 | `user_states` | 0x40a64d0 |
| 2 | `oracle` | 0x40f1c60 |
| 3 | `total_net_deposit` | 0x46a7a50 |
| 4, 6, 18 | `total_non_bridge_deposit`, `adl_shortfall_remaining`, `znfn` | 0x46a6d80 |
| 5 | `perform_auto_deleveraging` | 0x3fd2570 |
| 7 | `bridge2_withdraw_fee` | 0x46a8910 |
| 8 | `daily_exchange_scaled_and_raw_vlms` | 0x3c7cd80 |
| 9 | `halted_assets` | 0x3fc7de0 |
| 10, 15, 16 | `override_max_signed_distances_from_oracle`, `isolated_external`, `isolated_oracle` | 0x3ca6000 |
| 11 | `max_withdraw_leverage` | 0x3fbc390 |
| 12, 13 | `last_set_global_time`, `lnsgt` | 0x3fd2100 |
| 14 | `usdc_ntl_scale` | 0x4125410 |
| 17 | `moh` | 0x449f8d0 |

## What the differences were

* After reading `oracle` or `user_states` the first copy still tests for an old value and drops it. This copy does so only for
  `moh`. The compiler leaves the test out when it can see that the drop of `Oracle` keeps no pointer to its argument, and that
  depends on the drops below it. In the node's drops of `Oracle` (0x3f3f360) and `ReferenceOracle` (0x3f42d40) all maps but one are
  opened, that is, written as loops over `IntoIter::dying_next`. A map type gets that form here from a second by-value user in the
  crate. The nested drops are only the reason for the walkers, not a result of this packet: the drop of `ReferenceOracle` has
  another length here than in the node.
* The drops in the reader itself: `halted_assets` and the day map are opened, the three maps from asset to number are called
  (0x39340c0). In the first copy it is the other way round for the last two kinds.
* The `io::Error` drop is called with its value by reference (0x3f38b20) and `ErrorCode` drops are inlined, as in the other
  readers of this address range.

## Build devices

The record is read in a small crate of its own (`solo` in `harness/b/src/main.rs`) with 3 codegen units; 6 give the same bytes, 1, 2,
4, 5, 7, 8, 10, 12, 14 and 16 do not. One walker takes a set by value, nine take a map; leaving out any of the ten changes the
code. Two small functions take `io::Error` by value. All of these were chosen by comparison, the map types by reading the node's
drops. They say nothing about the node's own callers or crates.

The harness is a copy of that of the first copy with another `main.rs`. Field names come from the node's texts. Field types and
the names of generic arguments are inferred from layout and callees.

## Verifier

`verify.py` is the shared template with one change that this packet does not need for a match: an unnamed relocated constant
is compared by the start of its section, as in [RE-010-node115-outcome-tracker-json-first](../RE-010-node115-outcome-tracker-json-first/).

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 55 referenced symbols: 34 equal body; 16 different body; 2 same length; 1 static or table; 1 not compiled by this harness; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `core::ptr::drop_in_place::<p05_json::oracle_hip3::MainOrHip3>` | `0x3f385a0` | core::ptr::drop_in_place::<alt_state_decode::dex::MainOrHip3> (RE-007-node115-dex-registry-identity-batch-12) | different body: 767 bytes built, 901 in the node |
| `core::ptr::drop_in_place::<p05_json::oracle_hip3::Oracle>` | `0x3f3f360` | core::ptr::drop_in_place::<Oracle> (oracle pxs2, err_dur_guard, ror, msoe, lmpe, (RE-001-i3929-rust-core-p06-userstates-drop) | same length, 8 fixed bytes differ |
| `core::ptr::drop_in_place::<p05_json::trackers::UserStates>` | `0x3f3f930` | core::ptr::drop_in_place::<UserStates> (clearinghouse user_to_state, users_with_ (RE-001-i3929-rust-core-p06-userstates-drop) | different body: 771 bytes built, 1005 in the node |
| `core::ptr::drop_in_place::<p05_json::trackers::PerpMeta>` | `0x3f39080` | core drop_in_place of PerpMeta layout in clearinghouse root (RE-001-node115-perp-meta-copies) | different body: 284 bytes built, 376 in the node |
| `<p05_json::Ntl as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deseria` | `0x46a6d80` | exact copy of node115-l1-quantity-json-46a7390; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 1626 bytes built, 1550 in the node |
| `<p05_json::UsdcNtl as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Des` | `0x46a8910` | exact copy of node115-l1-quantity-json-46a8f20; every callee and data referent i (RE-001-node115-exact-copy-registration) | different body: 1626 bytes built, 1550 in the node |
| `<p05_json::Ntli as serde_core::de::Deserialize>::deserialize::<&mut serde_json::de::Deseri` | `0x46a7a50` | NtliPriv JSON quantity reader via (RE-001-node115-l1-quantity-json) | different body: 1549 bytes built, 1548 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x3fd2100` | serde_json (1.0.154) _ZN98_$LT$$RF$mut$u20$serde_json..de..Deserializer$LT$R$GT$ (RE-002-i3929-zforks-vendor-peer-relocations) | different body: 317 bytes built, 316 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x40f1c60` | nothing | different body: 19877 bytes built, 20553 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x4021c60` | nothing | different body: 7496 bytes built, 7638 in the node |
| `<&mut serde_json::de::Deserializer<serde_json::read::StrRead> as serde_core::de::Deseriali` | `0x40a64d0` | nothing | different body: 12119 bytes built, 12217 in the node |
| `<p05_json::L1Map<p05_json::exch::Date, p05_json::book::AddCrossScaledVlm> as serde_core::d` | `0x3c7cd80` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-002-node115-elf-json-small-map) | different body: 2352 bytes built, 1733 in the node |
| `<p05_json::L1Map<p05_json::exch::Perp, f64> as serde_core::de::Deserialize>::deserialize::` | `0x3ca6000` | JSON reader of the 64-entry pair map (SmallMap::deserialize, (RE-001-node115-foundation-small-map-json-wave4) | different body: 2295 bytes built, 1726 in the node |
| `<serde_json::de::Deserializer<serde_json::read::StrRead>>::peek_error` | `0x3ef1a90` | serde_json _ZN10serde_json2de21Deserializer$LT$R$GT$10peek_error17hc9bdd91bd5c87 (RE-002-node115-json-reader-error-copies-link) | different body: 207 bytes built, 102 in the node |
| `<alloc::collections::btree::map::IntoIter<p05_json::exch::Date, p05_json::book::AddCrossSc` | `0x390e190` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 942 bytes built, 938 in the node |
| `<alloc::collections::btree::map::IntoIter<p05_json::exch::Perp, alloc::collections::btree:` | `0x390d330` | rustc 1.95.0 alloc::collections::btree::map::IntoIter<K,V,A>::dying_next (RE-002-node115-wave20-mono-link) | different body: 850 bytes built, 834 in the node |
| `<alloc::collections::btree::map::BTreeMap<p05_json::exch::Perp, f64> as core::ops::drop::D` | `0x39340c0` | alloc (rustc-1.95.0-sysroot) _ZN99_$LT$alloc..collections..btree..map..BTreeMap$ (RE-002-node115-location-order-link) | same length, 14 fixed bytes differ |
| `<serde_json::read::StrRead as serde_json::read::Read>::parse_str` | `0x5c56b60` | serde_json 1.0.140/1.0.154 (overflow-checks): one of 3 identical bodies, e.g. _Z (RE-002-node115-serde-json-reserve-link) | different body: 1069 bytes built, 619 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/de.rs`, `serde_json/src/read.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- The names are those of the harness, not of the node.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-007-node115-clearinghouse-json-second/harness/Cargo.toml
python3 -B research/work-items/RE-007-node115-clearinghouse-json-second/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
