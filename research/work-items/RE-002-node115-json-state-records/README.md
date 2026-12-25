# Pretty JSON writers of the clearinghouse, bridge, funding and position records

- Component: bridge, foundation, risk, staking; dependencies: vendored-crates. Issues: [3929, 3916, 3917, 11389].
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Base: `origin/main` `80579d9dc7`.
- Claim status: observation for bytes, unwind data, constants and call destinations; inference for type names, which come from the harness.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** 10 complete functions of the node (7,727 bytes, 6,797 equal without masking) equal functions that rustc 1.95.0 emits for the harness in this packet. Its source is independent code; type and function names in it are descriptive. Codegen-unit counts are build devices, not claims about the node.

| Node function | Bytes | Build | Compiled function |
| --- | ---: | --- | --- |
| `0x5ab7510` | 646 | two | `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as serde_core::ser::Serializer>::serialize_struct_varian` |
| `0x5aeb660` | 625 | two | `<json_state::risk::UserStates as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::` |
| `0x5aebca0` | 1,357 | two | `<json_state::risk::Clearinghouse as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::se` |
| `0x5aee110` | 995 | base | `<json_state::risk::Margin as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::Pret` |
| `0x5aef3a0` | 968 | two | `<json_state::risk::Position as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::Pr` |
| `0x5aef7f0` | 657 | two | `<json_state::risk::Funding as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::Pre` |
| `0x5afb5a0` | 932 | two | `<json_state::risk::Bridge as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::Pret` |
| `0x5afd280` | 427 | two | `<json_state::risk::Release as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::Pre` |
| `0x5b00ae0` | 730 | two | `<json_state::risk::FundingRates as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser` |
| `0x5b06d30` | 390 | two | `<json_state::risk::Since as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::Prett` |

Builds: `two` is `harness/Cargo.toml`, 2 units, flags `['--cfg=cent', '--cfg=lev']`; `base` is `harness/Cargo.toml`, 2 units.

## What the functions do

Nine functions write one record each as an object through serde_json 1.0.154's `PrettyFormatter` into a `Vec<u8>`; 0x5ab7510 is the
library method `serialize_struct_variant` that two of them call. All of them sit in one code region (0x5ab7510 to 0x5b06d30) and call the
same separate `PrettyFormatter::end_object` (0x5b56530).

Observed in the node (keys, order, offsets, callees):

| Function | Bytes | Fields: key at offset |
| --- | ---: | --- |
| 0x5aebca0 | 1357 | meta 0, user_states 0x60 (0x5aeb660), oracle 0x148, total_net_deposit 0x4a8, total_non_bridge_deposit 0x4b0, perform_auto_deleveraging 0x508, adl_shortfall_remaining 0x4b8, bridge2_withdraw_fee 0x4c0, daily_exchange_scaled_and_raw_vlms 0x2f8, halted_assets 0x4c8, override_max_signed_distances_from_oracle 0x318, max_withdraw_leverage 0x509, last_set_global_time 0x4f0, lnsgt 0x4fc, usdc_ntl_scale 0x4e0, isolated_external 0x338, isolated_oracle 0x358, moh 0x378, znfn 0x4e8 |
| 0x5aeb660 | 625 | user_to_state 0, users_with_positions 0xb0, check_all_users_for_liquidatables 0xe0, asset_to_oi_szi 0x90, open_order_tracker 0x48, ar 0xc8 |
| 0x5afb5a0 | 932 | eth_id_to_deposit_votes 0x18, finished_deposits_data 0x160, dvp 0x60, dvpd 0x1c0, dvs 0x180, lfd optional time at 0x1d8, withdrawal_signatures 0x80, withdrawal_finalized_votes 0xb8, finished_withdrawal_to_time 0x1a0, validator_set_signatures 0xf0, validator_set_finalized_votes 0x128, bal 0x1c8, last_pruned_deposit_block_number 0x1d0, oaw 0x1e4, r 0 (0x5afd280) |
| 0x5b00ae0 | 730 | asset_to_premiums 0x120, override_impact_usd 0, default_clamp 0x140, default_impact_usd 0x148, hl_only_perps 0x150, use_binance_formula 0x168, perp_to_funding_multiplier 0x48, perp_to_funding_interest_rate 0x90, perp_to_funding_clamp 0xd8 |
| 0x5b06d30 | 390 | t time at 8, w u64 at 0; value of the staking delegation rows |
| 0x5afd280 | 427 | `"b"` or `{"c": {"i": u64 at 8, "a": u64 at 0x10}}` |
| 0x5aee110 | 995 | `{"C": x}` or `{"I": {"l": x, "u": raw}}` |
| 0x5aef3a0 | 968 | s i64 at 0x10, l at 0 (0x5aee110), M u32 at 0x38, f at 0x18 (0x5aef7f0), e u64 at 0x30, each left out at its default |
| 0x5aef7f0 | 657 | a, o, c i64 at 0, 8, 0x10, each left out when zero |

Inferred: the type names, and the types of the fields whose writers are separate functions. Those are stand-ins (`Far`, `Seq`, `List`) with
the size of the gap in the node's record; only the addresses of their writers are tied to the node. The first four records are
`repr(C)` in the node's memory order with a writer in the node's key order in the form of `derive(Serialize)`; the others are derived.

## What decided the match

- 2 codegen units.
- A field type with two users is written by a call of `serialize_entry`; a field type with one user is written by a call of its own
  `serialize_field` instance with the key folded in (daily_exchange_scaled_and_raw_vlms, moh, dvs ..). `Others` and `Others2` are the second users
  that the node has elsewhere. `ar` is a newtype around the type of users_with_positions for the same reason.
- `close` calls `PrettyFormatter::end_object` directly, which keeps it a separate function.
- `Delta` (total_net_deposit and the raw USD of a leverage) calls `serialize_i64(self.0)` itself; a derived newtype loads the output
  before the value.
- The tables of single types in `main.rs` (with `cent` and `lev` in the build `two` only) were found by a search over optional users of library
  functions. They say nothing about the node's own calls.

## What is compared

For every function: length, all bytes outside the relocation fields, the unwind program and the exception table. Every field is resolved in the node: read-only constants by content, jump tables entry by entry, panic locations by file, line and column, string slices by text, and each call or data reference to one address per symbol. `cases.json` holds the bindings, `records.json` every field.

Of the 56 referenced symbols: 33 equal body; 22 different body; 1 import. (The basis is stated per symbol in `records.json`, `referents`. "equal body" means that the harness compiles the callee too and it equals the node function outside its own fields; the others are tied to the node only by their place in the caller.)

Callees whose harness body is not the one in the node (the harness types are layout stand-ins, or the unit count splits the callee differently):

| Symbol | Node address | What the registry has there | Harness body |
| --- | --- | --- | --- |
| `json_state::parts::sequence::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, s` | `0x5062510` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser10S (RE-010-alt-action-serializers) | different body: 46 bytes built, 1085 in the node |
| `json_state::parts::sequence::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, s` | `0x4ffbce0` | serde_core collect_seq for override_impact_usd with PrettyFormatter (RE-001-node115-pretty-funding-pairs) | different body: 46 bytes built, 652 in the node |
| `json_state::parts::sequence::<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, s` | `0x505f9b0` | serde_json 1.0.154 PrettyFormatter collect_seq monomorph; element types are layo (RE-002-i3929-json-collect-seq-p10) | different body: 46 bytes built, 1653 in the node |
| `<json_state::parts::Far<1, 20> as serde_core::ser::Serialize>::serialize::<&mut serde_json` | `0x5495080` | evm-rpc node115-dep-i3922-evm-rpc-serde-json-f64-5495080 (RE-011-i3922-evm-rpc-serde-json-f64-raw-equal-115) | different body: 40 bytes built, 230 in the node |
| `<json_state::parts::Far<54, 2> as serde_core::ser::Serialize>::serialize::<&mut serde_json` | `0x5180740` | risk struct serialize OracleTracker (RE-007-alt-serde-visitor-links) | different body: 40 bytes built, 740 in the node |
| `<json_state::parts::Far<9, 8> as serde_core::ser::Serialize>::serialize::<&mut serde_json:` | `0x5372020` | l1 VoteTrackerInner serialize {name, hsc, i} (RE-008-i3926-consensus-peer-relocations) | different body: 40 bytes built, 678 in the node |
| `<json_state::parts::Far<12, 1> as serde_core::ser::Serialize>::serialize::<&mut serde_json` | `0x5a26740` | assets struct serialize PerpMetaSnapshot (RE-004-i3908-assets-relocations-wave2) | different body: 40 bytes built, 380 in the node |
| `<json_state::risk::Margin as serde_core::ser::Serialize>::serialize::<&mut serde_json::ser` | `0x5aee110` | nothing | different body: 991 bytes built, 995 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x4fcd720` | serde_json () _ZN100_$LT$$RF$mut$u20$serde_json..ser..Serializer$LT$W$C$F$GT$$u2 (RE-002-node115-revm-alloy-wave18-census) | different body: 306 bytes built, 316 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x506a590` | serde_json 1.0.154 Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry<str, (RE-002-node115-p11-json-newtype-sets) | different body: 678 bytes built, 1313 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x5098e10` | serde_json (1.0.154) Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry, e (RE-001-i3906-foundation-relocations-wave3) | different body: 694 bytes built, 344 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x509a6f0` | serde_json (1.0.154) Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry, e (RE-001-node115-foundation-json-entry-variants) | different body: 694 bytes built, 344 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x506f370` | serde_json (1.0.154) Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry, e (RE-001-node115-foundation-json-entry-variants) | different body: 694 bytes built, 344 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x50885a0` | <serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyForm (RE-008-node115-pretty-state-writers) | different body: 694 bytes built, 887 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x50a0b30` | serde_json (1.0.154) Compound<&mut Vec<u8>, PrettyFormatter>::serialize_entry, e (RE-001-i3906-foundation-relocations-wave3) | different body: 694 bytes built, 346 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x50996f0` | rmp 0.8.14 / serde serializer generic (_ZN10serde_core3ser12SerializeMap15serial (RE-010-i3912-action-serializers-rmp0814) | different body: 775 bytes built, 151 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x509f0d0` | serde_core 1.0.229: serde_core::ser::SerializeMap::serialize_entry (RE-002-node115-serde-json-zmij-link) | different body: 257 bytes built, 390 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x5093e30` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser12S (RE-010-alt-action-serializers) | different body: 257 bytes built, 252 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x507d0f0` | serde/rmp-serde generic instance, caller not established (_ZN10serde_core3ser12S (RE-010-alt-action-serializers) | different body: 257 bytes built, 252 in the node |
| `<serde_json::ser::Compound<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatter> as ` | `0x5086250` | serde_core (1.0.229) SerializeMap::serialize_entry::<str, transparent u32 newtyp (RE-005-node115-pretty-newtype-entry) | different body: 257 bytes built, 251 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x51325f0` | serde_json _ZN24node115_json_value_bytes9write_i6417h34ca14f522e1a233E (RE-002-node115-json-vec-integers-link) | different body: 467 bytes built, 474 in the node |
| `<&mut serde_json::ser::Serializer<&mut alloc::vec::Vec<u8>, serde_json::ser::PrettyFormatt` | `0x51325f0` | serde_json _ZN24node115_json_value_bytes9write_i6417h34ca14f522e1a233E (RE-002-node115-json-vec-integers-link) | different body: 467 bytes built, 474 in the node |

Panic locations in crates that the node builds from its own `z_vendor` copy (`serde_json/src/ser.rs`) have the file, line and column of the published version used here.

## Limits

- One compiled body can fit several element types, so the type arguments are only an example that compiles to these bytes.
- That a library function is equal does not show which first-party code calls it.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-002-node115-json-state-records/harness/Cargo.toml
python3 -B research/work-items/RE-002-node115-json-state-records/verify.py --rebuild --controls
```

`verify.py` alone replays the stored bodies. [offline.log](offline.log) is the output of the last command.
