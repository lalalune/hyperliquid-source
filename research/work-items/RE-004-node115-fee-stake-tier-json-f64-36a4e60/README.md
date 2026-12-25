RE-004 (#3913): StakeDiscountTier serde_json pretty serializer in the 0x36a crate (1 window, 661 B, relocation-qualified match)
=========================================================================================================================

Status: matches (relocation-qualified) for one new #115 window, 0x36a4e60..0x36a50f5 (661 B). No gate flip.

Observations (offline.log)
- 0x36a4e60 writes "{", then the key "boms" (0x459ef0, len 4) through the out-of-line
  SerializeMap::serialize_entry 0x4643ed0, which is shared with other f64 fields of this crate
  (MakerFractionTier 0x36a3200 calls it twice). The "discount" entry (0x459470, len 8) is inlined:
  serialize_key 0x4713ba0, the ": " separator, an out-of-line call to 0x36a4070 (sole caller) and
  has_value = true. It ends with the PrettyFormatter end_object (newline, indent, "}").
- harness/ = harness of RE-004-node115-stake-discount-json-pretty with one change:
  StakeDiscountTier.boms (bps_of_max_supply_staked) is a plain f64 instead of Frac. That makes boms use the
  shared serialize_entry<str, f64> mono and leaves serialize_entry<str, Frac> with a single caller, which
  is inlined. rustc 1.95.0, ThinLTO, serde_json 1.0.145 with raw_value. Two builds give the same body.
- Raw-equal 591/661; the other 70 bytes are 19 relocation fields, each bound: direct calls to pinned FDE
  starts (serialize_entry 0x4643ed0, serialize_key 0x4713ba0, 0x36a4070, do_reserve_and_handle 0x43bd910),
  GOT slots through .rela.dyn (memcpy GLOB_DAT; panic 0x1680e60, add/sub overflow 0x1681da0/0x1681e40,
  serde_json Error::syntax 0x5c54800 RELATIVE), key constants compared byte for byte, and panic Locations
  naming serde_json/src/ser.rs with this build line/column. All 661 one-bit changes are rejected.
- Negative control: serde_json without raw_value gives StakeDiscountTier serialize sizes 3/261/594/771,
  none equal to the rebuilt body.

Inference
- In this crate (0x36a region) StakeDiscountTier.boms serializes as a plain f64 while discount keeps the
  Frac path. The 0x5497300 copy (RE-004-node115-stake-discount-json-pretty) takes both fields through
  Frac::serialize. The two copies may come from different versions of the type or from different inlining
  in their crates; this packet does not decide between them.
- 0x36a4070 is registered as node115-dep-i3922-evm-rpc-serde-json-f64-36a4070 (serde_json serialize_f64,
  component evm-rpc). Here it is the Frac::serialize call site of a fees type (sole caller 0x36a4f34).
  Its label and owner are not changed by this packet.

Not claimed / unknowns
- The serde_json version is not identified exactly (#115 vendors it; the callee label says 1.0.154).
- Callees are not credited here.

Reproduce: python3 verify.py (replay); python3 verify.py --build (rebuild + negative control; needs the
crates of harness/Cargo.lock in the cargo cache). Overlap check: python3 tools/byte_window_overlaps.py.
