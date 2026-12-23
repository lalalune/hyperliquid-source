# RE-007 / 3916 · Clearinghouse and UserStates pretty JSON writers (0x4482170, 0x446b620)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Addresses are ELF virtual addresses in hex, ends exclusive. Static analysis only. No gate change.

| Function | Bytes | Raw equal | Outside relocation fields | Status |
| --- | ---: | ---: | ---: | --- |
| 4482170..44826af Clearinghouse writer | 1343 | 1165 | 1143/1143 equal | relocation-qualified |
| 446b620..446b831 UserStates writer | 529 | 458 | 449/449 equal | relocation-qualified |

[verify.py](verify.py) builds [src/node115-risk-user-states-pretty](../../../src/node115-risk-user-states-pretty)
offline (rustc 1.95.0, ThinLTO, opt-level 3, overflow checks, 16 codegen units, v0 symbols,
-C save-temps; serde 1.0.229, serde_json 1.0.154 with raw_value and unbounded_depth, indexmap
2.10.0, itoa 1.0.11, tikv-jemallocator 0.6.0, all from repository paths), takes both functions
from the post-ThinLTO objects and compares them with the complete .eh_frame FDE extents of node 115
using tools/byte_progress.compare. Relocation fields are masked and then checked one by one: 19 key
literals and 2 serde_json ser.rs 2022:9 Locations hold the same bytes in node 115 (21 data fields),
each symbol selects a single target address, and 6 corrupted inputs are rejected. The raw
output is [offline.log](offline.log); verify.py --rebuild rebuilt the packet identically.
tests/test_risk_clearinghouse_pretty_115.py rechecks the committed bodies without building.

## Observations

* 0x4482170 writes, in this order, the keys meta, user_states, oracle, total_net_deposit,
  total_non_bridge_deposit, perform_auto_deleveraging, adl_shortfall_remaining, bridge2_withdraw_fee,
  daily_exchange_scaled_and_raw_vlms, halted_assets, override_max_signed_distances_from_oracle,
  max_withdraw_leverage, last_set_global_time, lnsgt, usdc_ntl_scale, isolated_external,
  isolated_oracle, moh, znfn through a PrettyFormatter (indent increment checked at ser.rs 2022:9).
  Field offsets: meta +0, user_states +0x60, oracle +0x148, daily +0x2f8, override +0x318,
  isolated_external +0x338, isolated_oracle +0x358, moh +0x378, total_net_deposit +0x4a8,
  total_non_bridge_deposit +0x4b0, adl +0x4b8, bridge2 +0x4c0, halted_assets +0x4c8,
  usdc_ntl_scale +0x4e0, znfn +0x4e8, the two times +0x4f0 and +0x4fc, perform +0x508,
  max_withdraw_leverage +0x509. Its one direct caller is 46155df (not registered here).
* meta, user_states, oracle and total_net_deposit are written in place: serialize_key 4713ba0,
  the ': ' separator, then the value writer (3c40400, 446b620, 38b8ba0, and the i64 writer 41d5380
  with the value loaded from +0x4a8). Five fields go through per-field serialize_field calls
  that carry their key themselves (44f46e0, 44f4900, 44f40c0, 44f3d00 and the end 44f4f10); the
  rest call shared serialize_entry functions with the key (4649110 for the four u64 fields,
  4649840 bool, 464a630, 46652f0 for the three f64 maps, 4658bf0 for both times).
* 44f40c0 (usdc_ntl_scale) passes the field pointer on to 465d1a0, which writes a one-element
  sequence of the f64 at that pointer.
* 0x446b620 has one caller, 4482279 in 0x4482170 (key user_states). It writes user_to_state
  (+0, through 4663f30), users_with_positions (+0xb0, in place, set writer 4614d00),
  check_all_users_for_liquidatables (+0xe0, 4649840), asset_to_oi_szi (+0x90, 4664840),
  open_order_tracker (+0x48, 44f4610) and ar (+0xc8, 44f4ad0), then ends through 44f4f10.

## Inferences

* The writers are the derived Serialize impls of Clearinghouse and UserStates, the types that the
  RE-001 state readers decode with the same field sets (Clearinghouse in
  research/work-items/RE-001-node115-p08-book-drop/harness/l/src/oracle_hip3.rs, UserStates in
  trackers.rs there). The writer order puts bridge2_withdraw_fee before
  daily_exchange_scaled_and_raw_vlms, so the source declares them in that order.
* They are registered as risk: Clearinghouse state is l1/src/clearinghouse code. RE-001 owners.tsv
  only gives crate:serde_json as a lead, from the serde_json Locations that the derive inlines.
  0x4482170 was allocated to the assets part lists by address proximity.
* Exploratory builds (not part of the committed evidence, recorded as harness facts): itoa 1.0.11
  is needed (with 1.0.19 the i64 entry is not inlined); total_net_deposit needs a
  serde(transparent) i64 newtype (the derived newtype form swaps two loads); UsdcNtl must be the
  same type as Ntl; the companion struct ChCompany in the clearinghouse module keeps the bool,
  BTreeSet and i64 serialize_field calls inline; MainOrHip3 must be an enum of 0x130 bytes (a
  derived enum Serialize pulls serialize_key inline everywhere, so the harness enum writes its
  variants by hand); UserStates must sit in its own module so that it stays out of line.

## Unknowns

* The real types behind PerpMeta, Oracle, MainOrHip3, DailyScaledVlms, PerpUserState, Time and
  MaxLeverage. They are layout stand-ins with the observed sizes and only shape callees.
* The callees themselves are not claimed by this packet; most are registered by other packets.
* Copies of either body elsewhere in the binary were not searched beyond the part lists.
