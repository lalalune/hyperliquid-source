RE-004 (#3913): fee rmp-serde serializers Quad, BuySell, Flags (owned Vec writer) and Flags (4 windows, 2546 B relocation-qualified)
======================================================================================================================================

Status: matches (relocation-qualified) for four new #115 windows. No gate flip.

Observations (offline.log)
- 0x547aa70 (863 B, Quad: w, u u64 and C, P i64, skipped when zero), 0x548e970 (477 B, BuySell: b, s
  u64 skipped when zero) and 0x54a00e0 (566 B, Flags) are the rmp_serde::Serializer<Vec<u8>> (owned
  writer) monos of the fee types of the earlier pair/quad packets. Their one-byte keys are inline
  immediates, so they are compared as raw bytes.
- 0x549fb90 (640 B) is the borrowed-writer (Serializer<&mut Vec<u8>>) Flags serializer: keys "r"
  (0x928f85) and "b" (0x928f88), each a Flag(bool) newtype skipped when false, written through
  rmp Marker::to_u8 (0x57d0b20). It was parked in an earlier run at 611 B in another harness; in this
  harness (Flags declared in the vip module next to Quad) it is reproduced.
- harness/ = harness of RE-004-node115-fee-skip-zero-quad-rmp + vip::Flags + ser_rmp_owned. rustc
  1.95.0 ThinLTO; two builds give the same bodies. Raw-equal 819/863, 453/477, 596/640, 536/566;
  every other byte is a relocation field.
- Relocation fields are bound: per-window pinned call destinations (verify.py UNITS[*].calls),
  one-byte key constants pinned to their VAs, longer constants compared byte for byte. Every one-bit
  change of each window is rejected.
- Negative controls, each scoped: A (borrowed &mut Vec writer in ser_rmp_owned) reproduces none of the
  three owned bodies; B (Flags fields as plain bool) reproduces neither Flags body. Sizes are logged.

Not claimed / unknowns
- Callees are not credited. Rebuilt helper sizes are printed by --build; write_uint (926 B vs 901 B)
  and write_sint (1145 B vs 1115 B) differ from the #115 callees.
- Twins at 0x2bae250, 0x3befd50 (Quad), 0x2bb4540, 0x3692960 (BuySell), 0x2bc5410, 0x44a1fc0 (Flags)
  and 0x2bc5690, 0x44a1d80 (owned Flags) relocation-match but call other function copies, so they are
  not credited (audit rule h). verify.py prints their callee VAs.
- Field meanings of Quad and Flags and the owned-writer call sites are not recovered.

Reproduce: python3 verify.py (replay); python3 verify.py --build (rebuild + negative controls; needs
the crates of harness/Cargo.lock in the cargo cache). Overlap check: python3 tools/byte_window_overlaps.py.
