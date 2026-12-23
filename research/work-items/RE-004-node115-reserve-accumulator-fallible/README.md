# RE-004 #3908: ReserveAccumulator MessagePack writer 0x420ef00 (FallibleWriter buffer)

Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

This packet registers one previously uncompared #115 function, 0x420ef00..0x420f0c0 (448 B), under exchange:
the derived ReserveAccumulator::serialize for the rmp-serde Serializer over the to_vec_named FallibleWriter
buffer. It is compared with a function of the same length compiled from source (harness/, rustc 1.95.0,
ThinLTO, codegen-units 16, built by build.sh). 392 bytes are raw-equal; the other 56 are the 14 relocation
fields. Relocation values are not linked by us: check.py decodes each destination from the #115 bytes and
checks that it fits the symbol the rebuilt object names (same literal text, an FDE start for each call, one
destination per symbol). The CFI rows are equal, and all 449 one-byte flips or truncations of the target are
rejected. 0x420ef00 was on the assets-p01 part list by address; the type belongs to exchange.

## Observations
- 0x420ef00 is called once, from 0x416efe2 (function 0x416ec60). It selects a map or array header of length
  4 by the named-fields flag at +11, then writes the keys spot, order_ntl, max_px and ema (0x45a090, 0x7c8ad9,
  0x7c8ae2, 0x7c8ae8) and the values at +0x30 and +0x38 (u64 writer 0x3d517e0), +0x40 (f64) and +0 (the ema
  writer 0x3bf0e80).
- It has the same instructions as the registered borrowed-buffer writer 0x2d22840 (457 B,
  RE-008-node115-reserve-accumulator-serialize) except around max_px: here the f64 goes through an out-of-line
  serialize_f64 (0x4199450, 486 B, 44 direct callers) that returns its Result through memory, while 0x2d22840
  inlines serialize_f64 and calls rmp write_f64 (0x25e85a0, 417 B) itself. That moves one constant into r13
  and gives a 0x20-byte frame instead of 0x28.

## Reconstruction
- harness/src/main.rs: ReserveAccumulator with fields spot (Units), order_ntl (Notional), max_px (f64) and ema
  (EmaTracker) and derived Serialize, as in RE-008-node115-reserve-accumulator-serialize. EmaTracker is a
  stand-in (its writer is 641 B here against 548 B at 0x3bf0e80); it is compared only as a call target.
- build.sh copies the pinned rmp 0.8.14 into the build directory and puts inline(always) on
  rmp::encode::write_f64, the same device RE-007-risk-settled-rmp uses to get the 486-byte serialize_f64. It
  models the observed call boundary (write_f64 inlined into serialize_f64, serialize_f64 kept out of line);
  it is not a claim about the node source or build settings. Without it the same build gives 457 B
  (the 0x2d22840 form) and a 59-byte serialize_f64 (control in offline.log).
- The rebuilt callees write_map_len, write_array_len, write_str and serialize_f64 have the target sizes;
  write_uint is 1,966 B against 626 B at 0x3d517e0 and is compared only as a call target.

## Not matched (same neighbourhood, not registered)
- 0x420f0c0 (554 B): the serde_json PrettyFormatter ReserveAccumulator writer (caller 0x45fef80). In #115 every
  field writer is out of line and takes the key; to_vec_pretty in this build gives a 331-byte body with the
  field writers inlined.
- 0x420eaa0 (225 B, no direct caller): resets a hybrid book (a VecDeque of (u64, 72-byte value) pairs or a
  BTreeMap, cap niche i64::MIN) to an empty VecDeque after dropping it. Owner unknown.

## Reproduce
    python3 -B research/work-items/RE-004-node115-reserve-accumulator-fallible/check.py --check OBJ   (runs build.sh OBJ, about 40 s)
    python3 tools/run_tests.py --only tests/test_assets_reserve_accumulator_fallible_115.py

offline.log holds the commands and outputs behind every number above, including the control.
