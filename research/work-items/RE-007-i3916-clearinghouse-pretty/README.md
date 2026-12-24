# RE-007 / 3916 · Clearinghouse, UserStates, CumFunding and perp UserState and outcome spec pretty JSON writers (0x4482170, 0x446b620, 0x448b410, 0x3beac00, 0x4d6fee0, 0x4490790, 0x547c280), the outcome deployer row pretty JSON writer (0x3c0ab30, 0x275af60, 0x4d7b7d0) the ReserveAccumulator pretty JSON writer (0x420f0c0) the PerpMeta pretty JSON writer (0x3c40400) two pretty JSON u64 deque element writers (0x3d53640, 0x3d534c0) the order-book PriorityKey pretty JSON writer (0x4494d10) the open-order tracker PerpData pretty JSON writer (0x4484470, 0x517d8b0) a staking row pretty JSON writer (0x4222950) the order-book Book pretty JSON writer (0x38ccce0, 0x38cd8c0) the reference-oracle state pretty JSON writer (0x3670400), the staking epoch tracker and EpochState pretty JSON writers (0x36c6290, 0x36c6dc0) and the Exchange pt field pretty JSON writer (0x3bf00b0)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Addresses are ELF virtual addresses in hex, ends exclusive. Static analysis only. No gate change.

| Function | Bytes | Raw equal | Outside relocation fields | Status |
| --- | ---: | ---: | ---: | --- |
| 4482170..44826af Clearinghouse writer | 1343 | 1165 | 1143/1143 equal | relocation-qualified |
| 446b620..446b831 UserStates writer | 529 | 458 | 449/449 equal | relocation-qualified |
| 448b410..448b7f8 CumFunding writer | 1000 | 906 | 900/900 equal | relocation-qualified |
| 3beac00..3beb2fe perp UserState writer | 1790 | see offline.log | all equal | relocation-qualified |
| 4d6fee0..4d705de perp UserState writer, second instance | 1790 | see offline.log | all equal | relocation-qualified |
| 4490790..4490953 outcome spec writer (type name inferred) | 451 | see offline.log | all equal | relocation-qualified |
| 547c280..547c443 outcome spec writer, second instance | 451 | see offline.log | all equal | relocation-qualified |
| 3c0ab30..3c0ad26 outcome deployer row writer (exchange) | 502 | see offline.log | all equal | relocation-qualified |
| 275af60..275b156 outcome deployer row writer, second instance (exchange) | 502 | see offline.log | all equal | relocation-qualified |
| 4d7b7d0..4d7b9c6 outcome deployer row writer, third instance (exchange) | 502 | see offline.log | all equal | relocation-qualified |
| 420f0c0..420f2ea ReserveAccumulator writer (exchange) | 554 | 483 | all equal | relocation-qualified |
| 3c40400..3c405ec PerpMeta (Clearinghouse meta) writer | 492 | see offline.log | all equal | relocation-qualified |
| 3d53640..3d537be u64 deque element writer (foundation, rust-core; not registered here) | 382 | see offline.log | all equal | relocation-qualified |
| 3d534c0..3d5363e u64 deque element writer, second instance (foundation, rust-core; not registered here) | 382 | see offline.log | all equal | relocation-qualified |
| 4494d10..4494ff2 PriorityKey writer (orderbook) | 738 | see offline.log | all equal | relocation-qualified |
| 4484470..44847a3 open-order PerpData writer | 819 | see offline.log | all equal | relocation-qualified |
| 517d8b0..517dbe3 open-order PerpData writer, second instance | 819 | see offline.log | all equal | relocation-qualified |
| 4222950..4222bf1 staking row writer (staking; type name inferred) | 673 | see offline.log | all equal | relocation-qualified |
| 38ccce0..38ccfcc order-book Book writer (orderbook; registered first by RE-006-i3912-book-pretty-json, not registered here) | 748 | see offline.log | all equal | relocation-qualified |
| 38cd8c0..38cdbac order-book Book writer, second instance (orderbook; registered first by RE-006-i3912-book-pretty-json, not registered here) | 748 | see offline.log | all equal | relocation-qualified |
| 3670400..3670658 reference-oracle state writer (field types are stand-ins) | 600 | 528 | all equal | relocation-qualified |
| 36c6290..36c6544 staking epoch tracker writer (staking) | 692 | 609 | all equal | relocation-qualified |
| 36c6dc0..36c7075 staking EpochState writer (staking; registered first by RE-002-i3929-p12-trading-state-rematch, not registered here) | 693 | 624 | all equal | relocation-qualified |
| 3bf00b0..3bf0320 Exchange pt field writer (exchange; type name a stand-in) | 624 | 548 | all equal | relocation-qualified |

The two outcome spec rows are compared here but NOT registered: RE-002-node115-state-sequence-writers
registered both extents from compiled source first (see [withdrawn.json](withdrawn.json)). This packet
registers the other seventeen windows (the two deque element writers are also
already registered, by RE-001-node115-pretty-deque-numbers, and are listed in withdrawn.json); the three outcome deployer windows are registered under
exchange, which owns the deployer row (its MessagePack writer 0x3c0ad30 is exchange
RE-010-i3919-outcome-deployer-serialize), and so is the ReserveAccumulator window (its
MessagePack writers are exchange RE-008-node115-reserve-accumulator-serialize).

[verify.py](verify.py) builds [src/node115-risk-user-states-pretty](../../../src/node115-risk-user-states-pretty)
offline (rustc 1.95.0, ThinLTO, opt-level 3, overflow checks, 16 codegen units and 256 for the
book crate, v0 symbols,
-C save-temps; serde 1.0.229, serde_json 1.0.154 with raw_value and unbounded_depth, indexmap
2.10.0, itoa 1.0.11, chrono 0.4.38, impl-serde 0.4.0, tikv-jemallocator 0.6.0, all from repository paths), takes the six compiled functions
from the post-ThinLTO objects and compares them with the complete .eh_frame FDE extents of node 115
using tools/byte_progress.compare (the PerpUserState body against both 0x3beac00 and 0x4d6fee0, the OutcomeSpec body against both 0x4490790 and 0x547c280, the DeployerState body against 0x3c0ab30, 0x275af60 and 0x4d7b7d0, the ReserveAccumulator body against 0x420f0c0, the PerpMeta body against 0x3c40400, the deque element closure against 0x3d53640 and 0x3d534c0, the PriorityKey body against 0x4494d10, the PerpData body against 0x4484470 and 0x517d8b0, the staking row body against 0x4222950, the two Book bodies against 0x38ccce0 and 0x38cd8c0, the ReferenceOracle body against 0x3670400, the EpochTracker and EpochState bodies against 0x36c6290 and 0x36c6dc0, the GpState body against 0x3bf00b0).
Relocation fields are masked and then checked one by one: the key literals and serde_json ser.rs
Locations hold the same bytes in node 115 (146 data fields over the twenty-four windows), each symbol
selects a single target address, and 72 corrupted inputs are rejected. The raw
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
* 0x448b410 has one caller, 448b0c3 in the Position writer 448ae20 (key f). It counts the
  non-zero words at +0, +8 and +0x10 first (empty struct written as {}), then writes a, o, c
  in place: serialize_key 4713ba0, ': ', serialize_i64 41d5380, each skipped when zero.
* 448ae20 (Position, 1384 bytes) skips every field when default: s (+0x10, zero), l (+0, the
  Leverage Cross(20)), M (+0x38, 20), f (+0x18, all three words zero), e (+0x30, zero).

* 0x3beac00 (1790 bytes) writes the perp UserState keys u, p, D, l, S, r, each skipped when equal
  to its default; it first counts the fields that will be written (an empty state is written as {}).
  Field offsets and skip tests: u +0x48 (i64, zero; written through serialize_i64 41d5380), p +0
  (L1Map eq 3d24a20 against an empty Small map and the word at +0x20 zero; PositionMap writer
  4206910), D +0x28 (L1Map eq 3d22800; entry 464d090), l +0x68 (date word 0xf6401a, the chrono
  epoch, and both time words zero; collect_str 4592eb0 with a Display wrapper, the chrono
  NaiveDateTime Serialize), S +0x50 (both words zero; ScaledAndRawVlm writer 36752b0), r +0x60
  (zero; u64 entry 465f980, which calls the u64 formatter 46ef580). Its only caller is 466425d in
  the user_to_state entry 4663f30 (called by 0x446b620). The record stride there is 0x98.
* 0x4d6fee0 is a second body of the same shape (1790 bytes). It calls the same kinds of callee at
  other addresses (L1Map eq 4e05fe0 and 4e076b0, serialize_key 510d230, serialize_i64 51325f0,
  PositionMap writer 517ce20, ScaledAndRawVlm writer 4d77590) and its key literals equal the
  compiled ones. The compiled PerpUserState body matches it outside relocation fields as well.
* 0x4490790 (451 bytes) writes the keys r, n, d, k in that order: r is the field at +0x50,
  written as key, ': ' and a call to 4490a70 (an enum writer whose variants write the strings
  StandaloneOutcome with key side_names, Question, and QuestionOutcome with key parent); n (+0)
  and d (+0x18) go through the String entry 4663600, k (+0x30, 0x20 bytes) through the entry
  466a8c0, which walks a deque of 32-byte rows or a B-tree (a tree-or-deque map); the struct ends
  through 44f4f10. Its only caller is 46002ee in the pretty tree-or-deque collect_seq 45ffef0.
* 0x547c280 is a second body of the same shape (451 bytes; serialize_key 510d230, enum writer
  547cd90, String entry 509b8a0, map entry 506dde0, end 5672c70; only caller 50467ae) with the
  same key literals; the compiled OutcomeSpec body matches it outside relocation fields.
* 0x3c0ab30 (502 bytes) writes the keys at, ndo, vnm, a and sd in that order: at (+0x40) in place
  (serialize_key 4713ba0, ': ', then collect_str 4592eb0 with a Display wrapper, the chrono
  NaiveDateTime Serialize also used by 0x3beac00), ndo (+0x38) through the u64 entry 4648c20,
  vnm (+0) through the String entry 4663600, a (+0x4c) through the bool entry 4649840, sd (+0x18)
  through the out-of-line SerializeStruct::serialize_field 3d2d520 (which carries the key sd and
  calls the map entry 466a130); the struct ends through 3d2dd80. No field is skipped. Its only
  caller is 461819d. 0x275af60 and 0x4d7b7d0 are two more bodies of the same shape (callees at
  other addresses, listed in packet.json; only callers 256264d and 505457d) with the same key
  literals; the compiled DeployerState body matches all three outside relocation fields. A scan of
  every 502-byte function in RE-001 owners.tsv against the compiled body found only these three.
* 0x420f0c0 (554 bytes) writes the keys spot, order_ntl, max_px and ema in that order: spot (+0x30)
  in place (serialize_key 4713ba0, ': ', then 4504e20 called with the writer and the value, an
  argument-promoted u64 writer with the itoa loop inlined and 21 direct callers), order_ntl (+0x38)
  through the u64 entry 4649110, max_px (+0x40) through the f64 entry 4643ed0, ema (+0) in place
  through the out-of-line EmaTrackerCompact writer 3bf10b0 (registered by
  RE-001-i3906-foundation-relocations); the struct ends through 4308380. Its only caller is
  45ff33d in 45fef80. A scan of every 554-byte function in RE-001 owners.tsv against the compiled
  body found only this one.
* 0x3c40400 (492 bytes) writes the keys universe, pdi, marginTableIdToMarginTable, collateralToken
  and collateralTokenName in that order: universe (+0) through the Vec entry 4642890, pdi (+0x50) in
  place (serialize_key, ': ', then the argument-promoted serialize_u64 4504e20 with the writer and
  the value), marginTableIdToMarginTable (+0x30) through the map entry 46495e0, collateralToken
  (+0x58) through the shared entry 4646890, collateralTokenName (+0x18) through the String entry
  4647370; the struct ends through 3d2dd80. Its only caller is 4482213 in the Clearinghouse writer
  0x4482170 (key meta). A scan of every 492-byte function in RE-001 owners.tsv against the compiled
  body found only this one.
* 0x3d53640 and 0x3d534c0 (382 bytes each) are the two 382-byte siblings named in
  RE-001-node115-pretty-deque-ids: the serde_core collect_seq element closure (FnMut call_mut of the
  try_for_each fold) for a pretty JSON deque of a u64 newtype. Each writes newline or comma-newline
  and the indent, then the u64 through an out-of-line argument-promoted serialize_u64 (0x37be790
  and 0x43cdf40, with the writer and the value), and sets has_value. Callers: 0x4665c8c and 0x4665ccf
  in the deque entry 0x4665b40, and 0x461523c and 0x461526f in 0x4615140. A scan of every 382-byte
  function in RE-001 owners.tsv against the compiled body found only these two. Both extents were
  already registered from compiled source by RE-001-node115-pretty-deque-numbers; this packet only
  adds an independent reproduction and registers neither.
* 0x4494d10 (738 bytes) writes the keys r and o in that order: r (+8) through 4221260 (a u32 writer
  with the itoa loop inlined, called with the field pointer and the serializer, its result tested),
  o (+0) in place through the argument-promoted serialize_u64 37be790; the object end and its
  indent loop are inline. Callers: 4496677 in the PriorityDequeEntry writer 0x4496550 (registered
  under orderbook by RE-002-node115-trading-state-encoders) and 45f823d in 45f7f30. A scan of every
  738-byte function in RE-001 owners.tsv against the compiled body found only this one. It is
  registered under orderbook, the owner of its caller.
* 0x4484470 (819 bytes) writes the keys n, s, P, p and l in that order: n (+8, 16 bytes) through
  the entry 4656720 and s (+0x18, 16 bytes) through 464b6d0, each skipped when both words are zero;
  P (+0x28) in place through serialize_i64 41d5380, skipped when zero; p (+0) through the shared
  price entry 464a3c0 (which writes the u64 through the out-of-line itoa formatter 3d169d0); l
  (+0x30) through the shared u32 entry 4648d30. Its only caller is 466803d in the open-order
  tracker user_to_data entry 4667d20. 0x517d8b0 is a second body of the same shape (callees at other
  addresses, listed in packet.json; only caller 50004ec). A scan of every 819-byte function in RE-001
  owners.tsv against the compiled body found only these two.
* 0x4222950 (673 bytes) writes the keys c, m and e in that order: c (+0) and m (+8) through the same
  shared entry 46505b0 (32 direct callers; it writes the u64 through the out-of-line itoa formatter
  4301950), e (+0x10) in place through the argument-promoted serialize_u64 4504e20; the object end is
  inline. Its only caller is 4622ffd in the collect_seq 4622c10, called from the entry 466aac0 of the
  staking writer 0x4223ef0 (registered under staking), so it is registered under staking. A scan of
  every 673-byte function in RE-001 owners.tsv against the compiled body found only this one.
* 0x38ccce0 (748 bytes) writes the keys halfs, oid_to_key, cloid_tracker, bod, asset, user_states,
  last_trade_px and total_sz in that order: halfs through the [Levels; 2] entry 4654660, oid_to_key
  through the SeqMap entry 4669a80, cloid_tracker through the CloidTracker writer 434e0d0 (after an
  inline serialize_key 4713ba0), bod through the BookOrders writer 4217f90, asset through the entry
  46459a0, user_states through the L1Map serialize_field 3918370 (the user_states key text is not among this body's data references), last_trade_px through the shared
  price entry 464a3c0 and total_sz through the u64 entry 4646890; SerializeStruct::end 3918430. Its
  only caller is 45f7d5f in the serialize_entry 45f7bf0. 0x38cd8c0 is a second body of the same
  shape calling 464be20, 4218880, 464cc40 and 39183f0 at those places (only caller 461591f in
  46157b0). A scan of every 748-byte function in RE-001 owners.tsv against the compiled body found
  only these two. Both belong to orderbook (the field set is the order book of
  RE-007-node115-dex-book-ctor-match, and the BookOrders callees are registered under orderbook).
  Both extents were registered first by RE-006-i3912-book-pretty-json from its own compiled
  rebuild; this packet reproduces them independently and takes no credit for them.

* 0x3670400 (600 bytes, only caller 0x38b8cd7 in the risk OracleState writer 0x38b8ba0) writes the keys
  ktm (+0) and utl (+0x20) through out-of-line serialize_entry functions 0x46683d0 (1 caller) and
  0x4665020 (2 callers), then roc (+0x40) and pxdg (+0x78) through serialize_key 0x4713ba0, an inline
  :  and their out-of-line Serialize 0x4207c20 and 0x3c6e510; pxdg is skipped when the word at +0x90 is
  zero. The build reproduces all 600 bytes outside relocation fields and the four key literals.

* 0x36c6290 (692 bytes, only caller 0x3d2d42a in the serialize_field wrapper 0x3d2d3d0) writes the keys
  epoch_states (+0, entry 0x4648100), active_epoch (+0x58, in place through serialize_u64 0x43cdf40),
  cur_epoch_state (+0x20, EpochState writer 0x36c6dc0), cur_epoch (+0x60, in place), then
  epoch_duration_seconds (+0x50) and allowed_validators (+0x68) through the out-of-line serialize_field
  calls 0x37ba820 and 0x37ba420 (each holds its key text); end 0x37ba8a0 after a copy of the Compound.
  0x36c6dc0 (693 bytes) writes validator_states (+0, entry 0x4661eb0) and start_time (+0x20, collect_str
  0x4592eb0). The build reproduces both bodies outside relocation fields.

* 0x3bf00b0 (624 bytes, only caller 0x3d2d77a in the serialize_field wrapper 0x3d2d720 for key pt, called
  from the exchange ExchangeState writer 0x3c2f460) writes gpa (+0x88, entry 0x4663510), gpc (+0xa0, writer
  0x3bf0420), pgp (+0x40, entry 0x46626a0), prp (+0, writer 0x3bef4a0) and mdb (+0xa8, shared entry
  0x46505b0). The callee bodies show gpa is null when its first word is i64::MIN (an Option of a Vec),
  gpc has one key gm (u64 entry 0x4648c20), and prp has d, D, r (f64 entry 0x4643ed0), b, A (Option<f64>
  entry 0x46676a0) and a (bool entry 0x4649840). The build reproduces the 624 bytes and the five keys.

## Inferences

* The writers are the derived Serialize impls of Clearinghouse and UserStates, the types that the
  RE-001 state readers decode with the same field sets (Clearinghouse in
  research/work-items/RE-001-node115-p08-book-drop/harness/l/src/oracle_hip3.rs, UserStates in
  trackers.rs there). The writer order puts bridge2_withdraw_fee before
  daily_exchange_scaled_and_raw_vlms, so the source declares them in that order.
* 0x3beac00 is the derived Serialize of the perp user state, struct PerpUserState { u: Ntli,
  p: PositionMap, D: L1Map<NaiveDate, ScaledAndRawVlm>, l: NaiveDateTime, S: ScaledAndRawVlm,
  r: ScaledVlm }, every field with skip_serializing_if = is_default. The field set follows the
  RE-002-node115-trading-state-encoders harness (book.rs PerpUserState); this packet differs from it
  where the target shows otherwise: l is a NaiveDateTime whose default is the epoch (not an
  Option), D is an L1Map with 24-byte entries, and ScaledVlm and RawVlm are u64 newtypes (their
  defaults compare as integers). The L1Map equality used by is_default is
  len() == len() && iter().eq(other.iter()) (as in RE-001-i3914-l1-map-eq-and-cmp-wave2).
  User is modelled as an H160 written through impl_serde serialize_raw (the user_to_state entry
  4663f30 calls serialize_raw 3ee7590 with a 42-byte buffer and 20 input bytes).
* 0x4490790 is the derived Serialize of a struct declared as { r, n, d, k } (the writer order;
  rustc places r last). The name OutcomeSpec, String for n and d, and the TemplateRole and L1Map
  element types are inferred stand-ins (the enum variant strings suggest an outcome market
  template: name, description, a keyed map and a role); only its out-of-line callees depend on
  them. It is registered as risk with the outcome and question code (RE-007 outcome packets); the
  enum writer 4490a70 is registered by another packet under exchange.
* 0x3c0ab30 is the derived Serialize of the outcome deployer row, declared { at, ndo, vnm, a, sd }
  (the order of both the pretty writer and the MessagePack writer 0x3c0ad30). In the model at is
  a newtype Time(NaiveDateTime) (the MessagePack writer names the newtype Time), ndo a u64, vnm a
  String, a a bool and sd an L1Map<OutcomeSubDeployerActionVariant, BTreeSet<User>> (the RE-001
  readers' DeployerState field set). The type and field names are guesses; only the serde keys are
  linked. The first build of this model matched; no harness device was added for it.
* 0x420f0c0 is the derived Serialize of struct ReserveAccumulator { spot, order_ntl, max_px, ema }
  (the key order of the MessagePack writers of RE-008-node115-reserve-accumulator-serialize, which
  name the type). In the model (module book::reserve) spot is a u64 newtype Units, order_ntl a u64, max_px an
  f64 and ema a derived EmaTracker stand-in of 0x30 bytes; only the keys, the offsets and the callee
  kinds are observed. Harness devices, found in scratch builds (not archived): (1) a second u64
  newtype Lots in a companion struct UnitsCompanion gives serialize_u64 a second caller (with one
  caller it is inlined into an out-of-line Units::serialize, giving a 550-byte body that calls
  Units::serialize with the field pointer and the serializer); (2) the companion also holds an
  EmaTracker, so its derived writer stays out of line (an inline(never) hand-written stand-in is
  called through the GOT: 555 bytes); (3) a second user of ReserveAccumulator (write_reserve_vec),
  otherwise its writer is inlined into the map writer. Defining the types in a separate crate gives
  the same 554-byte body, so it is not needed.
  The same structure (out-of-line argument-promoted serialize_u64 reached from a newtype field)
  is a candidate explanation for the in-place u64 fields of RE-010-i3919-exchange-hardfork-serialize,
  which uses an inline(never) helper instead; not tested here.
* 0x3c40400 is the derived Serialize of the perp meta, declared { universe, pdi, margin table map,
  collateral_token, collateral_token_name } with rename_all camelCase and pdi renamed; in the model
  pdi is a u64 newtype PerpDexIndex. serde_json's serialize_u64 is #[inline], so every codegen
  unit that calls it gets its own local copy, which is inlined when it has a single caller. Node
  115 keeps two such copies out of line (4504e20 with 21 direct callers, 37be790 with 40). The
  harness companion MetaCompanion (a second u64 newtype in the meta module) gives the meta unit's
  copy a second caller. Scratch builds (not archived): with a plain u64 pdi the body is 501 bytes
  (pdi through the shared u64 entry), with the derived newtype alone 485 bytes (PerpDexIndex::serialize
  out of line with serialize_u64 inlined into it, called with the field pointer), and an
  inline(never) generic helper gave 489 bytes. The same reading explains the Units/Lots devices of
  0x420f0c0.
* In the model the deque is a VecDeque of a u64 newtype Qid inside a stand-in QHist, which also
  holds two fields of a second newtype Qid2 so that the unit's serialize_u64 copy has a second
  caller (the same device as MetaCompanion). The element and owner types are not established. In
  the same build the deque serialize_entry is 955 bytes with no difference outside relocations
  against 0x4665b40 and 0x465a9e0; both are already registered (0x465a9e0 by
  RE-007-node115-risk-question-entry, 0x4665b40 as a differing-callee copy) and are not
  re-registered here.
* 0x4494d10 is the derived Serialize of PriorityKey { r: PriorityRate, o: Oid } (the field set of
  the trading-state type library of RE-002-node115-trading-state-encoders; derive order r, o).
  Scratch builds (not archived): with PriorityRate in the same module the body is also 738 bytes
  but drops the result test after the r call (192 bytes differ), because the callee is then known
  to return Ok; with PriorityRate in its own module (its own unit) the body matches. In the same
  build the PriorityRate writer is 427 bytes with no difference outside relocations against
  4221260, which main already lists as an exact copy (exact-copies.json); it is not registered here.
* 0x4484470 is the derived Serialize of the open-order tracker's per-perp data, declared
  { n, s, P, p, l } with n: [Ntl; 2], s: [Sz; 2] (a second u64 newtype: with the same type for n
  and s one entry would serve both, while node 115 has two), P: Szi (i64), p: Px (a nonzero u64
  newtype in the seqmap crate whose Serialize is #[inline]) and l: u32; n, s and P skip when equal
  to their default. Field names are the serde keys; the types are inferred from the offsets, the
  skips and the callee kinds. Scratch builds (not archived): s: [u64; 2] swaps the two loads of the
  zero test (4 bytes differ); p: u64 puts p at the wrong offset; a Px without #[inline] keeps
  Px::serialize out of line and inlines the p entry (905 to 911 bytes).
* 0x4222950 is modelled as the derived Serialize of a struct { c, m, e } whose c and m are the
  u64 newtype Px of the seqmap crate with an inline Serialize (one type, as both use one entry) and
  e a u64 newtype Epoch, with the companion StkCompany (a second u64 newtype Epoch2 and a second
  StakeRow user). The first build of this model matched. The real type and field types are not
  established.
* The two Book bodies are modelled as two instances of a generic derived Book<K, V, O, A, U>
  (module obook of the book crate; layout from RE-007-node115-dex-book-ctor-match, Entry, Order,
  PKey and Level stand-ins after RE-006-node115-orderbook-serde-types). halfs is a plain
  [Levels<K, V>; 2] array, not a newtype, so that the [T; 2] entry forms out of line. The companion
  BookCompany (second users of the asset, price, u64 and Levels entries) keeps those entries shared.
  Both instances compile to the same bytes, so which concrete book (perp or spot) each target copy
  serves is not established; the instance named for each window is a choice. The Order stand-ins
  carry Option<u64>: with Option<u32> the extra u32 formatter user makes the shared u32 entry
  4648d30 inline into the PerpData writer (893 instead of 819 bytes), so this is a harness device.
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
  CumFunding needs skip_serializing_if with the generic is_default (as risk-p02 found for
  UserData) and its caller Position in another module; Leverage is a second hand-written enum
  stand-in for the same serialize_key reason. PerpUserState needs (a) the len-and-iterator
  L1Map equality (a derived PartialEq inlines L1Map eq and calls VecDeque eq) and (b) one compact
  serde_json::to_string user of u64 newtype fields in the book crate (VlmCompanionA,
  write_vca_compact): without it the u64 formatter (pre-link inline cost 405) is inlined into
  serialize_u64 and the r entry is inlined into the writer (scratch builds, not archived). A second PerpUserState caller, pretty companions and u64 map keys made no difference.
  These are harness devices, not claims about the node's source. With 16 codegen units for the book crate the
  units merge and all three bodies change, so the book crate uses 256.
* Position 448ae20 itself is NOT matched: with the same crate it builds to 1427 bytes (337
  target instructions, 344 built). Its M and e entries stay calls in node 115 (4648d30 shared
  with the Leverage writer, 4649110 which inlines serialize_u64 and calls the out-of-line u64
  formatter 4301950); in the build both entries are inlined. Not registered.

* ReferenceOracle model: an L1Map field gives the out-of-line entry form for ktm and utl (the upstream
  generic map writer lands in its entry, which is then too large to inline into the struct writer);
  a derived struct with a second caller (RefoCompany) gives the inline-key plus out-of-line Serialize
  form for roc and pxdg. #[repr(C)] pins the observed offsets.

* EpochTracker model: epoch_duration_seconds must be NonZeroU64 (a plain u64 is laid out after cur_epoch;
  checked with a standalone layout probe, not committed); active_epoch and cur_epoch are one u64 newtype
  with a second u64 newtype (EpochCount, EpochCompany) in the unit; allowed_validators needs its own
  element type (Validator), since a BTreeSet<User> shares collect_seq with other book fields and the
  serialize_field wrapper then inlines its entry; and the NonZeroU64 entry needs a second user in another
  module (nz_company::NzCompany), else the wrapper is inlined into the writer.

* GpState model: mdb must be a plain u64 newtype (a Px field has a niche and is laid out before gpc);
  the companion GpxCompany needs a Vec<GpaRow> so that the gpa entry calls the sequence writer out of line,
  without it a recheck of the Compound state appears after the gpc call (634 bytes).

## Unknowns

* The real types behind the PerpMeta field types (universe, margin tables), Oracle, MainOrHip3, DailyScaledVlms, Time and MaxLeverage, and
  the field types inside Position, ScaledAndRawVlm and the D map. They are layout stand-ins with the observed sizes and only shape callees.
* The callees themselves are not claimed by this packet; most are registered by other packets.
* The real Leverage writer shape (420a0d0) and why node 115 keeps serialize_key out of line
  although it has derived enum writers.
* The user_to_state entry 4663f30 is not matched (in scratch builds the outer sequence end is
  tail-duplicated); not registered. Scratch builds (not archived) narrowed it: everything up to
  the empty-sequence branch is equal; node 115 reloads the Vec length on the empty path and shares
  one ']' tail with the non-empty path, the build writes ']' with the length still in a register
  and keeps two tails (1773 against 1719 bytes). serde_json 1.0.152 (same ser.rs), indexmap 2.7.1,
  and SeqMap writers through a filter (1792), a manual serialize_seq loop (1874), collect_seq of
  &IndexMap, of as_slice, an inline(always) writer and a copy of the collect_seq body (all 1773)
  do not change it. The user_to_data entry 466c4b0 has the same difference.
* Copies of either body elsewhere in the binary were not searched beyond the part lists.
* ReferenceOracle (0x3670400): the real types of ktm, utl, roc and pxdg are not recovered; only their
  offsets, the skip test on +0x90 and the callee kinds are observed. Whether the real struct is
  repr(C) is unknown; the stand-ins use it only to reach the observed offsets.
* EpochTracker (0x36c6290): the L1Map key type, ValidatorState and the element type of allowed_validators
  are stand-ins; the type names EpochTracker and Validator are inferred from the keys.
* Exchange pt field (0x3bf00b0): the real type names and the element types of gpa and pgp are not
  recovered; GpState, Gpc, Prp, GpaRow and PgpRow are stand-in names.
