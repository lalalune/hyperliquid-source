RE-001 i3912: two L1Map MessagePack visitors of the EVM state copy, from the 4-unit build
=========================================================================================

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis only.
Component: foundation (first-party L1Map reader of the base crate, EVM state instances). Found from the action-wire part 5 list (#3912).

Observation
-----------

- 0x5998880 (737 B) is on the action-wire p05 list. Its callers and callees are those of the EVM L1Map readers of
  RE-001-node115-l1map-rmp-visitors-evm (it calls the row decoder 0x49013d0 and 0x4dafd10, which the registered
  visit_map 0x596a310 also calls).
- The harness of that packet, unchanged, built with the default 16 codegen units, gives a 737-byte
  Rows of Uint 256 and FixedBytes 32 visit_seq over the rmp SeqAccess that differs from 0x5998880 in 42 bytes outside relocation fields:
  rbx and r13 swap roles in the row loop.
- The same harness built with CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4 gives a body equal to 0x5998880 outside relocation fields,
  and one more L1Map visitor equal to an unregistered FDE: 0x59807c0 (1102 B). 1, 2, 8 and 32 units do not give 0x5998880
  (offline.log).

Result
------

| start | bytes | raw-equal | method | callee sizes equal / other / unknown |
| --- | ---: | ---: | --- | --- |
| 0x59807c0 | 1102 | 1038 | visit_map | 2 / 5 / 2 |
| 0x5998880 | 737 | 703 | visit_seq | 2 / 0 / 1 |

2 newly registered windows, 1,839 bytes, 1,741 raw-equal, in research/byte-windows/foundation-l1map-rmp-visitors-evm-cgu4.json.
Neither extent was registered on main when checked (git fetch right before registering).

Limits
------

- The body fixes the row layout and the visitor; it does not fix the value type. For 0x59807c0 five direct callees have another
  size than the target callees, so its value type (ValueState of Validator, CValidator, unit) is a layout stand-in. The label says so.
- Relocation fields stay masked. No gate changes.
- Negative result kept here: 0x59986c0 (443 B, same list) is the bin-as-seq Rows of NoVoter and Signature visitor. The
  RE-005-i3912-l1map-rmp-visitors harness, with and without its prealloc helper, gives a 435-byte body that equals the first
  crate copies 0x27e56e0 and 0x37b3030 (already registered by RE-008-alt-vote-trackers). #115's second copy keeps the two
  Vec-dealloc cleanup pads apart (8 bytes more); the harness merges them. Not matched.

Replay
------

    H=research/work-items/RE-001-node115-l1map-rmp-visitors-evm/harness
    export CARGO_TARGET_DIR=$TMPDIR/evm4 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" CARGO_PROFILE_RELEASE_CODEGEN_UNITS=4
    (cd $H && cargo +1.95.0 build --release --offline --locked)
    python3 research/work-items/RE-001-i3912-l1map-rmp-evm-cgu4/visitors.py --verify --rebuild $CARGO_TARGET_DIR/release/deps
    python3 tools/run_tests.py --only tests/test_l1map_rmp_visitors_evm_cgu4_115.py

visitors.py is a copy of the one in RE-001-node115-l1map-rmp-visitors-evm (it reads its prefix and shard from plan.json).
