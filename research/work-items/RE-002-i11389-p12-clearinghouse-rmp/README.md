# RE-002 / 11389 · Clearinghouse MessagePack struct-map writers (0x274fba0, 0x5aec1f0, 0x27502f0, 0x5aec940)

Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Addresses are ELF virtual addresses, ends exclusive. Static analysis only; the node was read, never run. No gate change.

| Window | Bytes | Raw equal | Outside relocation fields | Status |
| --- | ---: | ---: | ---: | --- |
| 274fba0..27502ec Clearinghouse::serialize, Serializer<Vec<u8>> | 1868 | 1664 | 1644/1644 | relocation-qualified |
| 5aec1f0..5aec93c same body, second copy | 1868 | 1659 | 1644/1644 | relocation-qualified |
| 27502f0..2750909 Clearinghouse::serialize, Serializer<&mut FallibleWriter> | 1561 | 1354 | 1333/1333 | relocation-qualified |
| 5aec940..5aecf59 same body, second copy | 1561 | 1349 | 1333/1333 | relocation-qualified |

Together 4 functions, 6,858 bytes, 6,026 raw-equal; 68 string-literal operands checked against the linked bytes, 158
other operands (calls, panic locations) recorded and not checked. Raw log: [offline.log](offline.log).

## How it was built

[rebuild.py](rebuild.py) is the reviewed pipeline of RE-002-node115-trading-state-encoders, cut down to one build
(rustc 1.95.0, ThinLTO, opt-level 3, 16 codegen units, -C save-temps, CARGO_INCREMENTAL=0, jemalloc; rmp-serde 1.3.0,
rmp 0.8.14, serde 1.0.229, all from repository paths, Cargo.lock without registry sources) and to the four functions of
[scope.txt](scope.txt). With --build DIR --write it compiles [harness/](harness), searches the post-ThinLTO objects for
bodies equal to these FDE extents outside relocation fields, checks every string literal at a relocation, stores
bodies.bin and comparison.json and registers research/byte-windows/fp-p12-clearinghouse-rmp.json. Without arguments it
replays the stored records and checks that a flipped code byte, a shorter extent and a different literal are rejected.
tests/test_p12_clearinghouse_rmp_115.py runs the replay.

harness/ is a copy of the trading-state-encoders harness with these changes (all in harness/l/src):

1. Clearinghouse has no skip_serializing_if and bridge2_withdraw_fee precedes daily_exchange_scaled_and_raw_vlms.
   Observation: both bodies pass the constant 19 to write_map_len/write_array_len, and the key order in the bodies is
   meta, user_states, oracle, total_net_deposit, total_non_bridge_deposit, perform_auto_deleveraging,
   adl_shortfall_remaining, bridge2_withdraw_fee, daily_exchange_scaled_and_raw_vlms, halted_assets,
   override_max_signed_distances_from_oracle, max_withdraw_leverage, last_set_global_time, lnsgt, usdc_ntl_scale,
   isolated_external, isolated_oracle, moh, znfn (the order of the matched pretty JSON writer RE-007-i3916-clearinghouse-pretty).
2. UserStates has no skips (constant 6) with the order user_to_state, users_with_positions,
   check_all_users_for_liquidatables, asset_to_oi_szi, open_order_tracker, ar, and is defined in oracle_hip3.rs next to
   Clearinghouse. Observation: 115 inlines the whole UserStates writer into both bodies. Inference: in 115 the two impls
   share a codegen unit; in the build they do only when they share a module.
3. MainOrHip3::Hip3 holds schema: Box<Hip3Schema> and a df IndexMap, the layout of the RE-007-node115-dex-registry-codec-167
   decoder library; MainOrHip3 is then 0x130 bytes and the scalar fields land at +0x4a8..+0x509 as in 115.
4. usdc_ntl_scale is UsdcNtlScale(f64), serialized through the tuple struct UsdcNtlScaleSerde(f64, u64) as found in
   RE-002-i11389-usdc-ntl-scale-rmp, defined in its own module usdc_scale.rs. Observation: the Vec<u8> body passes a
   pointer to the field to 0x282edc0, which tail-jumps to the out-of-line value serializer 0x25de4b0.

Build devices (not claims about 115 source), in p12_company.rs, included into oracle_hip3.rs:
- BoolCompany, FeeCompany, ScaleCompany: further users, in the same codegen unit, of the inline rmp-serde
  Compound::serialize_field local copies for bool, UsdcNtl and UsdcNtlScale. Without them the local copies are
  specialised on the one key Clearinghouse passes; in 115 the key is passed at run time (0x2830440 has three callers:
  0x274fba0, 0x2751fa0 ReferenceOracleConfigs, 0x276ac10 FundingTracker).
- ChNewtype(Clearinghouse) with rmp_twice: Clearinghouse is reached through rmp-serde serialize_newtype_struct, as in 115
  (the only caller of 0x274fba0 is 0x226cbc0, serialize_newtype_struct), which keeps it external (the sret pointer is returned).
- trackers.rs no longer calls all::<UserStates>().

## Unknowns

- The writer type of 0x27502f0/0x5aec940 comes from the labels of their registered callees (0x2d18e80, 0x21fa4a0); the
  build compiles the same bytes, but the legacy symbol of the compiled body does not name the writer.
- The real modules and companions of the 115 types are not known; the devices above only reproduce their effect.
- The inner types (PerpMeta, Oracle, OpenOrderTracker, MainOrHip3 internals) are stand-ins; their writers are called
  out of line, so only their size and offsets enter these bodies.

Component risk (Clearinghouse state), not dependency code.
