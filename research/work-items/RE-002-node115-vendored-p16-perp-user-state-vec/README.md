RE-002 vendored-crates-p16 (#11389): PerpUserState rmp Serialize, Vec<u8> writer, 0x4d70b50, equal outside relocations
====================================================================================================================

Scope: 0x4d70b50..0x4d7129d (1869 bytes, complete #115 FDE). Component risk, as its registered FallibleWriter sibling
0x4d705e0 (RE-010-i3919-perp-user-state-serialize). The address was allocated to the orderbook part lists by proximity; it is
the same derive and family as the SpotUserState packets of this worker (RE-002-node115-vendored-p16-spot-user-state-vec).

Observations (committed output, offline.log)
- Build: the committed RE-002-node115-outcome-spec-pretty harness, copied, with probe.rs inserted before trackers::run and
  probe_run.rs at its start, and PerpUserState.l given the type chrono::NaiveDateTime (the harness has Option<Time>; #115
  compares the field with the 1970-01-01 constant 0xf6401a, and RE-010-i3919-perp-user-state-serialize uses NaiveDateTime);
  bin target, rustc 1.95.0, 8 codegen units, -C save-temps (verify.py --rebuild).
- The 1869-byte PerpUserState::serialize body (rebuilt.bin) is equal to #115 outside the relocation fields: 1737 raw-equal
  bytes, 132 relocation-field bytes, 0 differing bytes. 1737 one-byte corruption controls are each detected.
- Relocation destinations are decoded from #115 (the check is that one symbol never reaches two addresses). callees.py lists
  every field with the label of the registered window at its #115 destination: each names the same callee (L1Map eq,
  rmp write_map_len / write_array_len / write_sint / write_uint, PositionMap writer 0x517c850, collect_seq 0x52bf730,
  collect_str 0x5307170, ScaledAndRawVlm 0x4d77290, do_reserve_and_handle, drops of DailyScaledVlms and PositionMap);
  panic_in_cleanup (GOT slot 0x64df4c0) and _Unwind_Resume have no window.
- Not compared: unwind program and exception table.
- The same build also gives the 1386-byte FallibleWriter instance equal by normalized instructions to 0x4d705e0 (already
  registered by another packet; not registered here).

Build device (not a claim about #115 source): probe_run.rs pins the address of ScaledAndRawVlm::serialize for the two
Vec<u8> serializers (stops ThinLTO argument promotion; see the SpotUserState vec packet).

Reproduce: python3 verify.py (replay), python3 verify.py --rebuild (about 4 minutes), python3 callees.py.
