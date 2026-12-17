RE-004 (#3913): staking discount tier serde_json pretty serializers (2 windows, 1234 B relocation-qualified)
==========================================================================================================

Status: matches (relocation-qualified) for two new #115 windows. No gate flip.

Observations (offline.log)
- 0x5497300 (716 B) writes '{', the keys "boms" (0x459ef0) and "discount" (0x459470) through
  serialize_key (0x510d230), the ': ' separator and the two Frac values through 0x5495080: it is the
  serde_json PrettyFormatter Serialize mono of StakeDiscountTier. 0x5497750 (518 B) is the one of
  StakeDiscountTiers {tiers} (key "tiers" at 0x928f9b, serialize_entry 0x5090cb0).
- harness/ = harness of RE-004-node115-fee-owned-vec-rmp-2 plus serde_json 1.0.145 with the raw_value
  feature and ser_json_pretty (serde_json::to_vec_pretty). rustc 1.95.0 ThinLTO; two builds give the
  same bodies. Raw-equal 643/716 and 478/518; every other byte is a relocation field.
- Relocation fields are bound: direct calls to pinned FDE starts; GOT slots through .rela.dyn
  (memcpy GLOB_DAT; core panic, add/sub-overflow panics RELATIVE to pinned FDE starts); key and message
  constants compared with the exact object constant bytes; the three panic Locations must name a
  serde_json/src/ser.rs path and carry this build's line/column. Every one-bit change is rejected.
- Negative control: serde_json without raw_value (no Compound::RawValue arm) reproduces neither body.

Not claimed / unknowns
- The serde_json version is not identified exactly: 1.0.145 gives these bodies and the same panic
  Location line/column values; #115 vendors serde_json under z_vendor.
- Callees (serialize_key, Frac::serialize, serialize_entry) are not credited.
- Twins 0x2765db0 (StakeDiscountTier) and 0x2766510, 0x36a5230 (StakeDiscountTiers) call other
  function copies and are not credited (audit rule h). The MakerFractionTier pretty serializer
  0x5495af0 is already registered (node115-fp-ser2-fees-5495af0) and is not claimed here.

Reproduce: python3 verify.py (replay); python3 verify.py --build (rebuild + negative control; needs the
crates of harness/Cargo.lock in the cargo cache). Overlap check: python3 tools/byte_window_overlaps.py.
